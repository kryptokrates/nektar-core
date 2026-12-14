package fabric

import (
	"bytes"
	"context"
	"net/netip"
	"testing"
	"time"

	"github.com/bsv-blockchain/go-sdk/script"
	"github.com/bsv-blockchain/go-sdk/transaction"
	"github.com/lightwebinc/shard-common/interest"

	"github.com/kryptokrates/nektar-core/eventbus"
)

func makeSampleAtomicBEEF(t *testing.T, tag string) []byte {
	t.Helper()
	ls := &script.Script{}
	_ = ls.AppendOpcodes(script.OpFALSE, script.OpRETURN)
	_ = ls.AppendPushData([]byte(tag))
	tx := transaction.NewTransaction()
	tx.AddOutput(&transaction.TransactionOutput{Satoshis: 0, LockingScript: ls})
	raw, err := tx.AtomicBEEF(false)
	if err != nil {
		t.Fatalf("AtomicBEEF: %v", err)
	}
	return raw
}

func TestBRC223InterestAndBRC149ZeroPollDelivery(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	srv, err := StartHubInterestServer(ctx, HubConfig{
		UDPListen: "127.0.0.1:0",
	})
	if err != nil {
		t.Fatalf("StartHubInterestServer: %v", err)
	}
	defer srv.Close()

	bus1 := eventbus.New()
	sub1, err := StartSubscriber(ctx, SubscriberConfig{
		Label:     "agent-bsv",
		Upstreams: []netip.AddrPort{srv.UDPAddr()},
		Bus:       bus1,
	})
	if err != nil {
		t.Fatalf("StartSubscriber 1: %v", err)
	}
	defer sub1.Close()

	bus2 := eventbus.New()
	sub2, err := StartSubscriber(ctx, SubscriberConfig{
		Label:     "agent-finance",
		Upstreams: []netip.AddrPort{srv.UDPAddr()},
		Bus:       bus2,
	})
	if err != nil {
		t.Fatalf("StartSubscriber 2: %v", err)
	}
	defer sub2.Close()

	topicBSV := "tm_nektar_regtest_dom_bsv"
	topicFin := "tm_nektar_regtest_dom_finance"
	sub1.SetTopics([]string{topicBSV})
	sub2.SetTopics([]string{topicFin})

	// Wait until BRC-223 UDP handshake acknowledges both topic routes (no busy-poll in production; test readiness check).
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if sub1.Client().Status(TopicID(topicBSV)) == interest.StatusOK &&
			sub2.Client().Status(TopicID(topicFin)) == interest.StatusOK &&
			srv.DistributorStats().Routes == 2 {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if got := srv.DistributorStats().Routes; got != 2 {
		t.Fatalf("expected 2 routed BRC-223 topic subscriptions, got %d", got)
	}

	s1 := bus1.Subscribe([]string{"fabric:" + topicBSV}, 8)
	defer s1.Close()
	s2 := bus2.Subscribe([]string{"fabric:" + topicFin}, 8)
	defer s2.Close()

	beefBSV := makeSampleAtomicBEEF(t, "bsv-knowledge-1")
	copied := srv.Fanout([]string{topicBSV}, beefBSV, netip.Addr{})
	if copied != 1 {
		t.Fatalf("expected Fanout(topicBSV) copied to strictly 1 interested subscriber, got %d", copied)
	}

	select {
	case ev := <-s1.Events():
		deliv, ok := ev.Payload.(DeliveryEvent)
		if !ok || deliv.Topic != topicBSV || !bytes.Equal(deliv.BEEF, beefBSV) {
			t.Fatalf("unexpected delivery on sub1: %+v", ev.Payload)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for zero-poll BRC-149 push on sub1")
	}

	// sub2 did NOT subscribe to topicBSV -> must receive zero records!
	select {
	case unexpected := <-s2.Events():
		t.Fatalf("sub2 received unrequested topic event: %+v", unexpected)
	case <-time.After(80 * time.Millisecond):
	}
}

func TestDEV01_BRC223HonorAntiReflectionAndScopedQuota(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// 1. Default AllowPrefixes MUST be fail-closed loopback (127.0.0.0/8 + ::1/128), never 0.0.0.0/0.
	srv, err := StartHubInterestServer(ctx, HubConfig{
		UDPListen:          "127.0.0.1:0",
		MaxTopicsPerSender: 64,
	})
	if err != nil {
		t.Fatalf("StartHubInterestServer: %v", err)
	}
	defer srv.Close()

	if srv.pol.Scope("127.0.0.1") == nil {
		t.Fatal("expected non-nil default Scope on hubInterestPolicy")
	}
	if got := srv.pol.Quota("127.0.0.1"); got != 64 {
		t.Fatalf("expected finite Quota=64, got %d", got)
	}
	if got := srv.pol.Bound("127.0.0.1", TopicID("tm_nektar_main_dom_ops")); got != interest.BoundQuota {
		t.Fatalf("expected BoundQuota, got %v", got)
	}
	if _, ok := srv.pol.Identify(netip.MustParseAddrPort("198.51.100.10:40000")); ok {
		t.Fatal("default AllowPrefixes must reject public IP 198.51.100.10")
	}
	if _, ok := srv.pol.Identify(netip.MustParseAddrPort("127.0.0.42:40000")); !ok {
		t.Fatal("default AllowPrefixes must accept loopback 127.0.0.42")
	}

	// Gate G2: remote sender attempting third-party TCP redirection MUST receive StatusBadAddress.
	topic := TopicID("tm_nektar_main_dom_ops")
	reflectDelivery := interest.Delivery{
		Kind:     interest.DeliverUnicast,
		Encoding: interest.EncodeRecords,
		Addr:     netip.MustParseAddr("203.0.113.5"),
		Port:     9000,
	}
	if st := srv.pol.Honor("198.51.100.10", netip.MustParseAddrPort("198.51.100.10:40000"), topic, reflectDelivery); st != interest.StatusBadAddress {
		t.Fatalf("expected StatusBadAddress for third-party redirection under default policy, got %v", st)
	}

	// Even if an operator explicitly sets 0.0.0.0/0, wildcard prefixes MUST NEVER authorize to != from!
	wildcardPol := &hubInterestPolicy{
		allow: []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0"), netip.MustParsePrefix("::/0")},
		quota: 64,
	}
	if st := wildcardPol.Honor("198.51.100.10", netip.MustParseAddrPort("198.51.100.10:40000"), topic, reflectDelivery); st != interest.StatusBadAddress {
		t.Fatalf("wildcard 0.0.0.0/0 must NEVER authorize third-party redirection (Paper 017 §9), got %v", st)
	}
	// Same-host delivery (to == from) remains allowed.
	selfDelivery := interest.Delivery{
		Kind:     interest.DeliverUnicast,
		Encoding: interest.EncodeRecords,
		Addr:     netip.MustParseAddr("198.51.100.10"),
		Port:     9000,
	}
	if st := wildcardPol.Honor("198.51.100.10", netip.MustParseAddrPort("198.51.100.10:40000"), topic, selfDelivery); st != interest.StatusOK {
		t.Fatalf("expected same-host delivery (to == from) to succeed, got %v", st)
	}

	// Explicit private/tunnel CIDR allows peers within that tunnel CIDR while rejecting outside targets.
	tunnelAllow, err := ParseAllowPrefixes("10.42.0.0/16, fd00:42::/48")
	if err != nil {
		t.Fatalf("ParseAllowPrefixes: %v", err)
	}
	tunnelPol := &hubInterestPolicy{allow: tunnelAllow, quota: 64}
	inTunnel := interest.Delivery{
		Kind:     interest.DeliverUnicast,
		Encoding: interest.EncodeRecords,
		Addr:     netip.MustParseAddr("10.42.1.5"),
		Port:     9000,
	}
	if st := tunnelPol.Honor("10.42.0.2", netip.MustParseAddrPort("10.42.0.2:40000"), topic, inTunnel); st != interest.StatusOK {
		t.Fatalf("expected explicit tunnel CIDR redirection to succeed, got %v", st)
	}
	if st := tunnelPol.Honor("10.42.0.2", netip.MustParseAddrPort("10.42.0.2:40000"), topic, reflectDelivery); st != interest.StatusBadAddress {
		t.Fatalf("expected outside-tunnel target to be refused, got %v", st)
	}
}

func TestDEV03_MultiTopicDeliveryDispatchesToSecondarySubscriber(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	srv, err := StartHubInterestServer(ctx, HubConfig{UDPListen: "127.0.0.1:0"})
	if err != nil {
		t.Fatalf("StartHubInterestServer: %v", err)
	}
	defer srv.Close()

	bus := eventbus.New()
	sub, err := StartSubscriber(ctx, SubscriberConfig{
		Label:     "agent-secondary-topic",
		Upstreams: []netip.AddrPort{srv.UDPAddr()},
		Bus:       bus,
	})
	if err != nil {
		t.Fatalf("StartSubscriber: %v", err)
	}
	defer sub.Close()

	topicPrimary := "tm_nektar_reg_dom_alpha"
	topicSecondary := "tm_nektar_reg_dom_beta"
	// Subscriber wants ONLY topicSecondary (index 1 in Fanout).
	sub.SetTopics([]string{topicSecondary})

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if sub.Client().Status(TopicID(topicSecondary)) == interest.StatusOK && srv.DistributorStats().Routes == 1 {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if got := srv.DistributorStats().Routes; got != 1 {
		t.Fatalf("expected 1 route for secondary topic, got %d", got)
	}

	evSub := bus.Subscribe([]string{"fabric:" + topicSecondary}, 4)
	defer evSub.Close()

	beef := makeSampleAtomicBEEF(t, "multi-topic-record")
	if copied := srv.Fanout([]string{topicPrimary, topicSecondary}, beef, netip.Addr{}); copied != 1 {
		t.Fatalf("expected Fanout to copy to 1 subscriber, got %d", copied)
	}

	select {
	case ev := <-evSub.Events():
		deliv, ok := ev.Payload.(DeliveryEvent)
		if !ok || deliv.Topic != topicSecondary || !bytes.Equal(deliv.BEEF, beef) {
			t.Fatalf("expected delivery tagged with subscriber's topic %q, got %+v", topicSecondary, ev.Payload)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for secondary-topic dispatch on EventBus")
	}
}
