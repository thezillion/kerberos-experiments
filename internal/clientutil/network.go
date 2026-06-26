package clientutil

import (
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"time"

	"github.com/jcmturner/gokrb5/v8/messages"
)

func sendTCP(kdc string, req []byte) ([]byte, error) {
	conn, err := net.DialTimeout("tcp", kdc, 5*time.Second)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	hdr := make([]byte, 4)
	binary.BigEndian.PutUint32(hdr, uint32(len(req)))
	if _, err := conn.Write(append(hdr, req...)); err != nil {
		return nil, err
	}
	if _, err := io.ReadFull(conn, hdr); err != nil {
		return nil, err
	}
	n := binary.BigEndian.Uint32(hdr)
	if n > 1<<20 {
		return nil, fmt.Errorf("response too large")
	}
	resp := make([]byte, n)
	if _, err := io.ReadFull(conn, resp); err != nil {
		return nil, err
	}
	var krbErr messages.KRBError
	if err := krbErr.Unmarshal(resp); err == nil {
		return resp, krbErr
	}
	return resp, nil
}
