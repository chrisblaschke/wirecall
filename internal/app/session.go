package app

import "github.com/chrisblaschke/wirecall/internal/transport"

// This file is the only importer of internal/transport (rule R12): every
// network byte wirecall sends goes through a session opened here.
func init() {
	SetSessionFactory(func(o SessionOptions) (Session, error) {
		return transport.New(transport.Options(o))
	})
}
