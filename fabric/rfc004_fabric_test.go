package fabric

import (
	"bytes"
	"context"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"
)

func TestRFC004_ObjectPlaneGroupAnd15TopicCap(t *testing.T) {
	// BRC-148 deterministic multicast group derivation across shard widths.
	for _, bits := range []uint{0, 4, 8, 12} {
		idx1, ip1, err := ObjectPlaneGroup(0x01, bits, "tm_nektar_memory_dom_weather")
		if err != nil {
			t.Fatalf("ObjectPlaneGroup(bits=%d): %v", bits, err)
		}
		idx2, ip2, err := ObjectPlaneGroup(0x01, bits, "tm_nektar_memory_dom_weather")
		if err != nil {
			t.Fatalf("ObjectPlaneGroup repeat(bits=%d): %v", bits, err)
		}
		if idx1 != idx2 || !ip1.Equal(ip2) || !ip1.IsMulticast() {
			t.Fatalf("non-deterministic or non-multicast ObjectPlaneGroup(bits=%d): (%d,%v) vs (%d,%v)", bits, idx1, ip1, idx2, ip2)
		}
	}

	payload := []byte{0x01, 0x00, 0xBE, 0xEF, 0xCA, 0xFE}

	// 0 topics -> rejected.
	if _, _, err := EncodeSubmissionRecord(nil, payload); err == nil {
		t.Fatal("expected 0 topics to be rejected")
	}

	// 15 topics -> accepted (exact BRC-149 / objfmt.BEEFMaxTopics limit).
	fifteen := make([]string, MaxSubmissionTopics)
	for i := range fifteen {
		fifteen[i] = "tm_nektar_memory_dom_t" + string(rune('a'+i))
	}
	rec, ids, err := EncodeSubmissionRecord(fifteen, payload)
	if err != nil || len(rec) == 0 || len(ids) != MaxSubmissionTopics {
		t.Fatalf("expected 15 topics to succeed, got len(rec)=%d len(ids)=%d err=%v", len(rec), len(ids), err)
	}

	// 16 topics -> rejected.
	sixteen := append(append([]string(nil), fifteen...), "tm_nektar_memory_dom_overflow")
	if _, _, err := EncodeSubmissionRecord(sixteen, payload); err == nil {
		t.Fatal("expected 16 topics to be rejected by BRC-149 15-topic cap")
	}
}

func TestRFC004_LanRelayStrictTopicSelectivityAndPublishRecord(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	// 1. Upstream BRC-223 HubInterestServer on distinct loopback IP (relay identifies upstream by IP).
	upstream, err := StartHubInterestServer(ctx, HubConfig{UDPListen: "127.0.0.10:0"})
	if err != nil {
		t.Fatalf("StartHubInterestServer: %v", err)
	}
	defer upstream.Close()

	// 2. Mock upstream edge ingress TCP server to verify interest-relay/publish forwarding.
	ingressLn, err := net.Listen("tcp", "127.0.0.10:0")
	if err != nil {
		t.Fatalf("listen ingress: %v", err)
	}
	defer ingressLn.Close()
	ingressGotCh := make(chan []byte, 4)
	go func() {
		for {
			c, aErr := ingressLn.Accept()
			if aErr != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				buf := make([]byte, 64<<10)
				for {
					n, rErr := conn.Read(buf)
					if n > 0 {
						cp := append([]byte(nil), buf[:n]...)
						select {
						case ingressGotCh <- cp:
						default:
						}
					}
					if rErr != nil {
						return
					}
				}
			}(c)
		}
	}()

	// 3. Start stock Lightweb distributing interest-relay + publish server (LanRelayServer).
	relaySrv, err := StartLanRelayServer(ctx, LanRelayConfig{
		Label:          "rfc004-lan-relay",
		DownUDPListen:  "127.0.0.20:0",
		DistributeAddr: "127.0.0.20:0",
		Upstreams:      []netip.AddrPort{upstream.UDPAddr()},
		PublishListen:  "127.0.0.20:0",
		PublishIngress: []string{ingressLn.Addr().String()},
		PublishSource:  netip.MustParseAddr("127.0.0.20"),
		WithdrawOnExit: true,
	})
	if err != nil {
		t.Fatalf("StartLanRelayServer: %v", err)
	}
	defer relaySrv.Close()

	topicWeather := "tm_nektar_memory_dom_weather"
	topicFinance := "tm_nektar_memory_dom_finance"

	// 4. Agent A subscribes ONLY to weather; Agent B subscribes ONLY to finance.
	var weatherCount atomic.Int32
	financeCh := make(chan DeliveryEvent, 4)

	subA, err := StartSubscriber(ctx, SubscriberConfig{
		Label:         "agent-weather",
		Upstreams:     []netip.AddrPort{relaySrv.DownUDPAddr()},
		AdvertiseAddr: netip.MustParseAddr("127.0.0.31"),
		OnObject: func(_ context.Context, _ DeliveryEvent) {
			weatherCount.Add(1)
		},
	})
	if err != nil {
		t.Fatalf("StartSubscriber A: %v", err)
	}
	defer subA.Close()
	subA.SetTopics([]string{topicWeather})

	subB, err := StartSubscriber(ctx, SubscriberConfig{
		Label:         "agent-finance",
		Upstreams:     []netip.AddrPort{relaySrv.DownUDPAddr()},
		AdvertiseAddr: netip.MustParseAddr("127.0.0.32"),
		OnObject: func(_ context.Context, ev DeliveryEvent) {
			select {
			case financeCh <- ev:
			default:
			}
		},
	})
	if err != nil {
		t.Fatalf("StartSubscriber B: %v", err)
	}
	defer subB.Close()
	subB.SetTopics([]string{topicFinance})

	// Wait until relay distributor registers routes for both downstream subscribers.
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if relaySrv.Relay().Distributor().Stats().Routes >= 2 {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if got := relaySrv.Relay().Distributor().Stats().Routes; got < 2 {
		t.Fatalf("expected >=2 downstream routes on LanRelayServer, got %d", got)
	}

	// 5. Publish a BRC-149 submission record for topicFinance via PublishRecordToAddr.
	financeBEEF := []byte{0x01, 0x00, 0xBE, 0xEF, 0x11, 0x22, 0x33, 0x44}
	if err := PublishRecordToAddr(ctx, relaySrv.PublishAddr().String(), []string{topicFinance}, financeBEEF); err != nil {
		t.Fatalf("PublishRecordToAddr: %v", err)
	}

	// Verify upstream edge ingress received the published submission record.
	select {
	case raw := <-ingressGotCh:
		if !bytes.Contains(raw, financeBEEF) {
			t.Fatalf("upstream ingress record missing financeBEEF payload: %x", raw)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for PublishRecordToAddr delivery to upstream ingress")
	}

	// 6. Fanout topicFinance on the relay distributor: Agent B MUST receive it, Agent A MUST receive 0 objects!
	relaySrv.Fanout([]string{topicFinance}, financeBEEF, netip.Addr{})
	select {
	case ev := <-financeCh:
		if ev.Topic != topicFinance || !bytes.Equal(ev.BEEF, financeBEEF) {
			t.Fatalf("unexpected Agent B delivery: topic=%q beef=%x", ev.Topic, ev.BEEF)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for selective topicFinance delivery to Agent B")
	}
	time.Sleep(100 * time.Millisecond)
	if got := weatherCount.Load(); got != 0 {
		t.Fatalf("BRC-223 selectivity violated: Agent A (weather) received %d finance objects", got)
	}
}
