package kcm

import (
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
)

type Client struct {
	socket string
}

func NewClient(socket string) *Client {
	return &Client{socket: socket}
}

func DefaultCacheName() (string, error) {
	uid := os.Getuid()
	return fmt.Sprintf("%d:primary", uid), nil
}

func (c *Client) call(op byte, name string, data []byte) ([]byte, error) {
	conn, err := net.Dial("unix", c.socket)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	hdr := make([]byte, 7)
	hdr[0] = op
	binary.BigEndian.PutUint16(hdr[1:3], uint16(len(name)))
	binary.BigEndian.PutUint32(hdr[3:7], uint32(len(data)))
	if _, err := conn.Write(hdr); err != nil {
		return nil, err
	}
	if len(name) > 0 {
		if _, err := conn.Write([]byte(name)); err != nil {
			return nil, err
		}
	}
	if len(data) > 0 {
		if _, err := conn.Write(data); err != nil {
			return nil, err
		}
	}
	rhdr := make([]byte, 7)
	if _, err := io.ReadFull(conn, rhdr); err != nil {
		return nil, err
	}
	dlen := binary.BigEndian.Uint32(rhdr[3:7])
	if dlen == 0 {
		return nil, nil
	}
	out := make([]byte, dlen)
	_, err = io.ReadFull(conn, out)
	return out, err
}

func (c *Client) Get(name string) ([]byte, error) {
	return c.call(OpGet, name, nil)
}

func (c *Client) Put(name string, data []byte) error {
	resp, err := c.call(OpPut, name, data)
	if err != nil {
		return err
	}
	if len(resp) >= 3 && string(resp[:3]) == "ERR" {
		return fmt.Errorf("%s", string(resp))
	}
	return nil
}

func (c *Client) Destroy(name string) error {
	_, err := c.call(OpDestroy, name, nil)
	return err
}

func ParseKCMName(ccname string) (cacheName string, err error) {
	// KCM:toy:UID:NAME or KCM:UID:NAME
	if len(ccname) < 4 || ccname[:4] != "KCM:" {
		return "", fmt.Errorf("not a KCM ccache: %s", ccname)
	}
	rest := ccname[4:]
	parts := splitKCM(rest)
	if len(parts) == 0 {
		uid := os.Getuid()
		return strconv.Itoa(uid) + ":primary", nil
	}
	if parts[0] == "toy" {
		parts = parts[1:]
	}
	if len(parts) == 1 {
		uid := os.Getuid()
		return strconv.Itoa(uid) + ":" + parts[0], nil
	}
	return parts[0] + ":" + parts[1], nil
}

func splitKCM(s string) []string {
	var out []string
	cur := ""
	for i := 0; i < len(s); i++ {
		if s[i] == ':' {
			out = append(out, cur)
			cur = ""
			continue
		}
		cur += string(s[i])
	}
	if cur != "" {
		out = append(out, cur)
	}
	return out
}
