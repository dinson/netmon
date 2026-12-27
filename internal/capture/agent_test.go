package capture

import (
	"bytes"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
)

func TestFrameRoundTrip(t *testing.T) {
	in := &RawPacket{TS: time.Unix(1700000000, 123456789), Iface: "en0", LinkType: layers.LinkTypeEthernet, OrigLen: 1500, Data: []byte{1, 2, 3, 4, 5}}
	var buf bytes.Buffer
	if err := writeFrame(&buf, frPacket, encodePacket(in)); err != nil {
		t.Fatal(err)
	}
	typ, p, err := readFrame(&buf)
	if err != nil || typ != frPacket {
		t.Fatal(typ, err)
	}
	out, err := decodePacket(p)
	if err != nil || out.Iface != "en0" || out.LinkType != layers.LinkTypeEthernet || out.OrigLen != 1500 || !out.TS.Equal(in.TS) || !bytes.Equal(out.Data, in.Data) {
		t.Fatalf("%+v %v", out, err)
	}
	// oversized / truncated frames must be rejected, not allocated
	if _, _, err := readFrame(bytes.NewReader([]byte{1, 0xff, 0xff, 0xff, 0xff})); err == nil {
		t.Fatal("oversized frame accepted")
	}
	if _, err := decodePacket([]byte{9, 'a'}); err == nil {
		t.Fatal("truncated packet accepted")
	}
}

func TestRawRecorderRotatesPCAPNG(t *testing.T) {
	dir := t.TempDir()
	rec, err := NewRawRecorder(dir, 1, 2, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	payload := make([]byte, 60000)
	for i := 0; i < 80; i++ { // ~4.8MB => several 1MB files, only 2 kept
		name, lt := "en0", layers.LinkTypeEthernet
		if i%2 == 1 {
			name, lt = "lo0", layers.LinkTypeNull
		}
		rec.Write(&RawPacket{TS: time.Now(), Iface: name, LinkType: lt, OrigLen: len(payload), Data: payload})
		time.Sleep(time.Millisecond)
	}
	rec.Close()
	files, _ := filepath.Glob(filepath.Join(dir, "capture-*.pcapng"))
	if len(files) != 2 {
		t.Fatalf("want 2 retained files, got %v", files)
	}
	f, _ := os.Open(files[1])
	defer f.Close()
	r, err := pcapgo.NewNgReader(f, pcapgo.DefaultNgReaderOptions)
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for {
		_, _, err := r.ReadPacketData()
		if err != nil {
			break
		}
		n++
	}
	if n == 0 || r.NInterfaces() < 1 {
		t.Fatalf("packets=%d interfaces=%d", n, r.NInterfaces())
	}
	if fi, _ := os.Stat(files[0]); runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600 {
		t.Fatalf("perm %v", fi.Mode().Perm())
	}
}
