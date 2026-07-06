// Cross-implementation differential test for (X)ChaCha20 / (X)ChaCha20-Poly1305.
//
// Motivation: a field report claimed the SIMD path produces a wrong keystream
// for XChaCha20 at bytes 48-63 (state words 12-15) on a Windows build, while
// the Portable path was correct. This program compares Portable, Simd128 and
// Simd256 against each other for exactly that scenario (seek(1), a message that
// spans bytes 48-63) and exits non-zero if any two implementations disagree, so
// it can be run on a real Windows runner in CI.
package bughunt_chacha

import "core:fmt"
import "core:os"
import "core:slice"
import "core:crypto/chacha20"
import "core:crypto/chacha20poly1305"

failures := 0

fail :: proc(format: string, args: ..any) {
	fmt.eprintf("FAIL: ")
	fmt.eprintfln(format, ..args)
	failures += 1
}

dump_first_diff :: proc(a, b: []byte) {
	for i in 0 ..< len(a) {
		if a[i] != b[i] {
			fmt.eprintfln("      first diff at byte %d (block %d, offset-in-block %d): ref=%02x got=%02x",
				i, i / 64, i % 64, a[i], b[i])
			return
		}
	}
}

main :: proc() {
	all_impls := [?]chacha20.Implementation{.Portable, .Simd128, .Simd256}

	// Report which SIMD impls are actually active on this host.
	fmt.println("Host / build:", ODIN_OS, ODIN_ARCH)

	// ---- Raw XChaCha20 keystream, seek(1) like chacha20poly1305 ----
	key: [32]byte
	xiv: [24]byte
	for i in 0 ..< 32 do key[i] = u8(i * 7 + 3)
	for i in 0 ..< 24 do xiv[i] = u8(0x80 + i)

	gen_xchacha :: proc(impl: chacha20.Implementation, key, xiv, out: []byte) {
		ctx: chacha20.Context
		chacha20.init(&ctx, key, xiv, impl)
		chacha20.seek(&ctx, 1)
		chacha20.keystream_bytes(&ctx, out)
	}

	lengths := [?]int{64, 65, 80, 85, 128, 192, 256, 512, 1024}
	for length in lengths {
		ref := make([]byte, length); defer delete(ref)
		gen_xchacha(.Portable, key[:], xiv[:], ref)
		for impl in all_impls[1:] {
			got := make([]byte, length); defer delete(got)
			gen_xchacha(impl, key[:], xiv[:], got)
			if !slice.equal(ref, got) {
				fail("XChaCha20 keystream len=%d impl=%v differs from Portable", length, impl)
				dump_first_diff(ref, got)
			}
		}
	}

	// ---- XChaCha20-Poly1305 seal, exact 85-byte handshake-shaped message ----
	k: [32]byte
	iv: [24]byte
	for i in 0 ..< 32 do k[i] = u8(i * 13 + 1)
	for i in 0 ..< 24 do iv[i] = u8(i * 3 + 5)
	aad := []byte{0xDE, 0xAD, 0xBE, 0xEF}

	plens := [?]int{16, 48, 64, 80, 85, 128, 200}
	for plen in plens {
		pt := make([]byte, plen); defer delete(pt)
		for i in 0 ..< plen do pt[i] = u8(i * 5)

		ref_ct := make([]byte, plen); defer delete(ref_ct)
		ref_tag: [16]byte
		{
			ctx: chacha20poly1305.Context
			chacha20poly1305.init_xchacha(&ctx, k[:], .Portable)
			chacha20poly1305.seal(&ctx, ref_ct, ref_tag[:], iv[:], aad, pt)
		}
		for impl in all_impls[1:] {
			ct := make([]byte, plen); defer delete(ct)
			tag: [16]byte
			ctx: chacha20poly1305.Context
			chacha20poly1305.init_xchacha(&ctx, k[:], impl)
			chacha20poly1305.seal(&ctx, ct, tag[:], iv[:], aad, pt)
			if !slice.equal(ref_ct, ct) {
				fail("XChaCha20-Poly1305 seal plen=%d impl=%v: ciphertext differs from Portable", plen, impl)
				dump_first_diff(ref_ct, ct)
			}
			if !slice.equal(ref_tag[:], tag[:]) {
				fail("XChaCha20-Poly1305 seal plen=%d impl=%v: tag differs from Portable", plen, impl)
			}
			// Round-trip: open with a different impl must recover plaintext.
			dec := make([]byte, plen); defer delete(dec)
			octx: chacha20poly1305.Context
			chacha20poly1305.init_xchacha(&octx, k[:], .Portable)
			ok := chacha20poly1305.open(&octx, dec, iv[:], aad, ct, tag[:])
			if !ok || !slice.equal(dec, pt) {
				fail("XChaCha20-Poly1305 open plen=%d (seal=%v/open=Portable): round-trip mismatch (ok=%v)", plen, impl, ok)
			}
		}
	}

	if failures == 0 {
		fmt.println("PASS: all (X)ChaCha20 implementations agree")
		os.exit(0)
	}
	fmt.eprintfln("TOTAL FAILURES: %d", failures)
	os.exit(1)
}
