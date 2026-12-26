//go:build !windows

package hub

import (
	"context"

	"github.com/bsv-blockchain/go-overlay-services/pkg/core/engine"
	nektarmod "github.com/kryptokrates/nektar-core/module"
	bmodule "github.com/lightwebinc/bcommon/module"
	oemodule "github.com/lightwebinc/overlay-engine/pkg/module"
)

func init() {
	oemodule.Register(nektarmod.Name, func(h oemodule.Host) (oemodule.Module, error) {
		m, err := nektarmod.New(h.Contract(), h.Env())
		if err != nil {
			return oemodule.Module{}, err
		}
		h.Go(func(ctx context.Context) { _ = m.Start(ctx) })
		return oemodule.Module{
			Topics:  m.Module.Topics,
			Lookups: m.Module.Lookups,
		}, nil
	})
}

var errOECannotEvict = oemodule.ErrCannotEvict

func oeTopicManager(tm bmodule.TopicManager) engine.TopicManager {
	return oemodule.TopicManager(tm)
}

func oeLookupService(svc bmodule.LookupService) engine.LookupService {
	return oemodule.LookupService(svc)
}

func oeConvertOutput(o *engine.Output) (*bmodule.Output, error) {
	return oemodule.Output(o)
}
