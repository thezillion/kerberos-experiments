package kdc

import (
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"sync"

	"github.com/jcmturner/gokrb5/v8/messages"
	"github.com/jcmturner/gokrb5/v8/types"
	"github.com/princemathew/kerberos-experiments/internal/realm"
)

type Server struct {
	Store *realm.Store
	mu    sync.Mutex
}

func ListenAndServe(store *realm.Store) error {
	s := &Server{Store: store}
	ln, err := net.Listen("tcp", store.Policies.Listen)
	if err != nil {
		return err
	}
	fmt.Printf("toy KDC listening on %s (realm %s)\n", store.Policies.Listen, store.Policies.Realm)
	for {
		conn, err := ln.Accept()
		if err != nil {
			return err
		}
		go s.serveConn(conn)
	}
}

func (s *Server) serveConn(conn net.Conn) {
	defer conn.Close()
	for {
		msg, err := readFramed(conn)
		if err != nil {
			if err != io.EOF {
				return
			}
			return
		}
		resp, err := s.dispatch(msg)
		if err != nil {
			return
		}
		if err := writeFramed(conn, resp); err != nil {
			return
		}
	}
}

func readFramed(conn net.Conn) ([]byte, error) {
	hdr := make([]byte, 4)
	if _, err := io.ReadFull(conn, hdr); err != nil {
		return nil, err
	}
	n := binary.BigEndian.Uint32(hdr)
	if n == 0 || n > 1<<20 {
		return nil, fmt.Errorf("invalid frame size %d", n)
	}
	buf := make([]byte, n)
	_, err := io.ReadFull(conn, buf)
	return buf, err
}

func writeFramed(conn net.Conn, b []byte) error {
	hdr := make([]byte, 4)
	binary.BigEndian.PutUint32(hdr, uint32(len(b)))
	if _, err := conn.Write(hdr); err != nil {
		return err
	}
	_, err := conn.Write(b)
	return err
}

func (s *Server) dispatch(b []byte) ([]byte, error) {
	if len(b) < 2 {
		return nil, fmt.Errorf("message too short")
	}
	var asReq messages.ASReq
	if err := asReq.Unmarshal(b); err == nil {
		return s.handleASReq(asReq)
	}
	var tgsReq messages.TGSReq
	if err := tgsReq.Unmarshal(b); err == nil {
		return s.handleTGSReq(tgsReq)
	}
	return s.krbError(types.PrincipalName{}, s.Store.Policies.Realm, 7, "unknown KDC request type")
}

func (s *Server) krbError(sname types.PrincipalName, realm string, code int32, text string) ([]byte, error) {
	errMsg := messages.NewKRBError(sname, realm, code, text)
	return errMsg.Marshal()
}
