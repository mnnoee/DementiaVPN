package control

import "dementia/ephemeral"

// ManagerAllocator adapts an ephemeral.Manager to the control Allocator.
type ManagerAllocator struct {
	Manager *ephemeral.Manager
}

func (a ManagerAllocator) Allocate() (Grant, error) {
	s, err := a.Manager.Allocate()
	if err != nil {
		return Grant{}, err
	}
	return Grant{
		PublicKey:  s.PublicKeyHex,
		Address:    s.Address,
		PrivateKey: s.PrivateKeyHex(),
		Expires:    s.Expires,
	}, nil
}

func (a ManagerAllocator) Release(publicKey string) error {
	return a.Manager.Release(publicKey)
}
