package kcm

import (
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"sync"
)

type Server struct {
	socket string
	dir    string
	mu     sync.RWMutex
}

func NewServer(socketPath string) *Server {
	return &Server{
		socket: socketPath,
		dir:    filepath.Join(filepath.Dir(socketPath), "caches"),
	}
}

func (s *Server) Run() error {
	if err := os.MkdirAll(s.dir, 0700); err != nil {
		return err
	}
	_ = os.Remove(s.socket)
	ln, err := net.Listen("unix", s.socket)
	if err != nil {
		return err
	}
	fmt.Printf("toy KCM listening on %s\n", s.socket)
	for {
		conn, err := ln.Accept()
		if err != nil {
			return err
		}
		go s.handle(conn)
	}
}

func (s *Server) handle(conn net.Conn) {
	defer conn.Close()
	for {
		op, name, data, err := readFrame(conn)
		if err != nil {
			return
		}
		resp, err := s.dispatch(op, name, data)
		if err != nil {
			_ = writeFrame(conn, []byte("ERR:"+err.Error()))
			continue
		}
		if err := writeFrame(conn, resp); err != nil {
			return
		}
	}
}

func (s *Server) dispatch(op byte, name string, data []byte) ([]byte, error) {
	switch op {
	case OpGet:
		return s.get(name)
	case OpPut:
		return s.put(name, data)
	case OpList:
		return s.list(name)
	case OpDestroy:
		return s.destroy(name)
	case OpResolve:
		return []byte("primary"), nil
	default:
		return nil, fmt.Errorf("unknown opcode %d", op)
	}
}

func (s *Server) cachePath(name string) string {
	return filepath.Join(s.dir, name+".ccache")
}

func (s *Server) get(name string) ([]byte, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return os.ReadFile(s.cachePath(name))
}

func (s *Server) put(name string, data []byte) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := os.WriteFile(s.cachePath(name), data, 0600); err != nil {
		return nil, err
	}
	return []byte("OK"), nil
}

func (s *Server) list(uidPrefix string) ([]byte, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	entries, err := os.ReadDir(s.dir)
	if err != nil {
		return nil, err
	}
	var out []byte
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		n := e.Name()
		if len(n) > 7 && n[len(n)-7:] == ".ccache" {
			base := n[:len(n)-7]
			if uidPrefix == "" || len(base) > len(uidPrefix) && base[:len(uidPrefix)] == uidPrefix {
				out = append(out, base...)
				out = append(out, '\n')
			}
		}
	}
	return out, nil
}

func (s *Server) destroy(name string) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	err := os.Remove(s.cachePath(name))
	if os.IsNotExist(err) {
		return []byte("OK"), nil
	}
	return []byte("OK"), err
}

func readFrame(conn net.Conn) (byte, string, []byte, error) {
	hdr := make([]byte, 7)
	if _, err := io.ReadFull(conn, hdr); err != nil {
		return 0, "", nil, err
	}
	op := hdr[0]
	nlen := binary.BigEndian.Uint16(hdr[1:3])
	dlen := binary.BigEndian.Uint32(hdr[3:7])
	nameb := make([]byte, nlen)
	if nlen > 0 {
		if _, err := io.ReadFull(conn, nameb); err != nil {
			return 0, "", nil, err
		}
	}
	datab := make([]byte, dlen)
	if dlen > 0 {
		if _, err := io.ReadFull(conn, datab); err != nil {
			return 0, "", nil, err
		}
	}
	return op, string(nameb), datab, nil
}

func writeFrame(conn net.Conn, data []byte) error {
	hdr := make([]byte, 7)
	hdr[0] = 0
	binary.BigEndian.PutUint16(hdr[1:3], 0)
	binary.BigEndian.PutUint32(hdr[3:7], uint32(len(data)))
	if _, err := conn.Write(hdr); err != nil {
		return err
	}
	if len(data) > 0 {
		_, err := conn.Write(data)
		return err
	}
	return nil
}
