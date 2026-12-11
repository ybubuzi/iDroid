// SPDX-License-Identifier: MIT

package aea

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"strings"
	"testing"

	"github.com/blacktop/lzfse-cgo"
	"github.com/ulikunitz/xz"
	"golang.org/x/crypto/hkdf"
)

func TestDecryptSegmentLZVN(t *testing.T) {
	plain := bytes.Repeat([]byte("iDroid AEA LZVN segment\n"), 128)
	compressed := make([]byte, len(plain))
	n := lzfse.EncodeLZVNBuffer(plain, compressed)
	if n == 0 || n >= uint(len(plain)) {
		t.Fatalf("LZVN fixture did not compress: %d bytes", n)
	}
	compressed = compressed[:n]

	// Authenticate an encrypted segment so the test reaches decompression through
	// the same path as both the random-access reader and full archive decryption.
	job := decryptSegment{
		cluster:    1,
		index:      2,
		clusterPRK: bytes.Repeat([]byte{0x42}, sha256.Size),
		header: SegmentHeader{
			CompressedSize: uint32(len(compressed)),
			Checksum:       sha256.Sum256(plain),
		},
	}
	keyInfo := binary.LittleEndian.AppendUint32([]byte(SegmentKeyInfo), job.index)
	var key headerKey
	if err := binary.Read(hkdf.Expand(sha256.New, job.clusterPRK, keyInfo), binary.LittleEndian, &key); err != nil {
		t.Fatal(err)
	}
	encrypted, err := cryptCTR(compressed, key.Key[:], key.IV[:])
	if err != nil {
		t.Fatal(err)
	}
	job.mac = getHMAC(key.MAC[:], encrypted, nil)

	for _, tt := range []struct {
		name        string
		compression compressionType
		size        int
		wantErr     string
	}{
		{"valid", LZVN, len(plain), ""},
		{"short output", LZVN, len(plain) + 1, "invalid LZVN segment"},
		{"overlong output", LZVN, len(plain) - 1, "invalid LZVN segment"},
		{"LZ4 is unsupported", LZ4, len(plain), "unsupported compression type: LZ4"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			segment := job
			segment.header.DecompressedSize = uint32(tt.size)
			var decoder segmentDecoder
			got, err := decoder.decrypt(bytes.NewReader(encrypted), segment, tt.compression, Sha256)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("decrypt error = %v, want %q", err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(got, plain) {
				t.Fatal("decrypted segment differs from the original plaintext")
			}
		})
	}
}

func TestDecryptSegmentLZMA(t *testing.T) {
	plain := bytes.Repeat([]byte("iDroid AEA LZMA segment\n"), 64)
	var stream bytes.Buffer
	zw, err := xz.NewWriter(&stream)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := zw.Write(plain); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	compressed := stream.Bytes()

	job := decryptSegment{
		cluster:    1,
		index:      3,
		clusterPRK: bytes.Repeat([]byte{0x42}, sha256.Size),
		header: SegmentHeader{
			CompressedSize:   uint32(len(compressed)),
			DecompressedSize: uint32(len(plain)),
			Checksum:         sha256.Sum256(plain),
		},
	}
	keyInfo := binary.LittleEndian.AppendUint32([]byte(SegmentKeyInfo), job.index)
	var key headerKey
	if err := binary.Read(hkdf.Expand(sha256.New, job.clusterPRK, keyInfo), binary.LittleEndian, &key); err != nil {
		t.Fatal(err)
	}
	encrypted, err := cryptCTR(compressed, key.Key[:], key.IV[:])
	if err != nil {
		t.Fatal(err)
	}
	job.mac = getHMAC(key.MAC[:], encrypted, nil)

	var decoder segmentDecoder
	got, err := decoder.decrypt(bytes.NewReader(encrypted), job, LZMA, Sha256)
	if err != nil {
		t.Fatalf("LZMA segment: %v", err)
	}
	if !bytes.Equal(got, plain) {
		t.Fatal("decrypted LZMA segment differs from the original plaintext")
	}
}
