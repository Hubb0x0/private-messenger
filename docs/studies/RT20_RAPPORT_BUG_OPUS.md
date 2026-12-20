# Panic on a single 40-byte mono CELT packet: shift overflow in `extract_collapse_mask` (opus-decoder 0.1.1)

> Not sent. This describes the same defect as issue #9 and pull requests #1 and #6 of
> `TadeuszWolfGang/Rusopus`. It is best posted as a comment on issue #9: what it adds is a
> self-contained, 40-byte, mono reproduction that needs no Ogg reader and no test file.

## Version

- `opus-decoder` 0.1.1 from crates.io (the latest release at the time of writing).
- rustc 1.97.0, x86_64 Linux. Any build with overflow checks enabled (the default `dev` and `test`
  profiles, or `overflow-checks = true`).

## Summary

`OpusDecoder::decode` panics on one crafted 40-byte packet instead of returning an error or decoding it:

```
thread 'main' panicked at opus-decoder-0.1.1/src/celt/vq.rs:118:21:
attempt to shift left with overflow
```

The packet was found by fuzzing (libFuzzer, under three minutes, starting from a valid mono voice
stream). It is a CELT-only, super-wideband, 20 ms, mono, single-frame packet (TOC byte `0xb8`). It
panics on a freshly created decoder, so no earlier packets are needed. Issue #9 reports the same
panic for a stereo file produced by a stock encoder, so the path is reachable with ordinary audio
too, not only with hostile input.

## Steps to reproduce

`Cargo.toml`:

```toml
[package]
name = "repro"
version = "0.1.0"
edition = "2024"

[dependencies]
opus-decoder = "=0.1.1"
```

`src/main.rs`:

```rust
use opus_decoder::OpusDecoder;

// TOC 0xb8: CELT-only, SWB, 20 ms, mono, one frame (code 0).
const PACKET: [u8; 40] = [
    0xb8, 0xc9, 0x83, 0x9e, 0xdc, 0x72, 0x80, 0x42, 0x52, 0xe3,
    0x0e, 0xc2, 0x96, 0x14, 0x6b, 0x97, 0x2f, 0xae, 0x96, 0xf3,
    0x53, 0x03, 0xc8, 0xcb, 0xe5, 0x29, 0xeb, 0xbd, 0x90, 0xe0,
    0x00, 0xe0, 0x6d, 0x3f, 0xa2, 0x19, 0x1f, 0x77, 0x8f, 0xb0,
];

fn main() {
    let mut decoder = OpusDecoder::new(16_000, 1).expect("decoder");
    let mut pcm = vec![0i16; decoder.max_frame_size_per_channel()];
    let result = decoder.decode(&PACKET, &mut pcm, false);
    println!("no panic: {result:?}");
}
```

Run `cargo run` (debug profile). The same packet as one hex string:

```
b8c9839edc72804252e30ec296146b972fae96f35303c8cbe529ebbd90e000e06d3fa2191f778fb0
```

Observed: the panic above. It also happens with `OpusDecoder::new(48_000, 1)`. Backtrace:

```
opus_decoder::celt::vq::extract_collapse_mask   src/celt/vq.rs:118
opus_decoder::celt::vq::alg_unquant             src/celt/vq.rs:160
quant_partition_mono                            src/celt/bands.rs:1301
quant_all_bands_mono                            src/celt/bands.rs:1623
decode_frame_with_ec                            src/celt/mod.rs:1433
OpusDecoder::decode                             src/lib.rs:118
```

In a release build without overflow checks we saw no panic: the shift amount wraps and the packet
decodes to some audio.

## Expected behaviour

`decode` never panics on any byte string. It either decodes the packet as libopus does or returns
`Err(OpusError::…)`.

## Cause

`src/celt/vq.rs`, `extract_collapse_mask`:

```rust
fn extract_collapse_mask(iy: &[i32], n: usize, b: usize) -> u8 {
    ...
    let mut mask = 0u8;
    for i in 0..b {
        ...
        if nonzero != 0 {
            mask |= 1 << i;          // line 118: overflows when i >= 8
        }
    }
    mask
}
```

`b` is the number of short blocks. A transient 20 ms frame has 8, and `quant_all_bands_mono` doubles
it once per time-divide step when `tf_change < 0` (`b_blocks <<= 1` in `bands.rs`), so `b` can be 16.
libopus keeps this mask in an `unsigned` for that reason. Here it is a `u8`, so bits 8 to 15 cannot be
represented and `1 << i` overflows.

## Suggested fix

Carry the mask as `u32` up to the caller, which already converts it (`.collapse_mask as u32` at
`bands.rs:1301`) and then folds the upper blocks down in `post_tf_collapse_mask` (`cm |= cm >> b`):

```rust
// PvqDecodeInfo
pub collapse_mask: u32,

fn extract_collapse_mask(iy: &[i32], n: usize, b: usize) -> u32 {
    if b <= 1 {
        return 1;
    }
    let n0 = n / b;
    let mut mask = 0u32;
    for i in 0..b {
        let mut nonzero = 0i32;
        for j in 0..n0 {
            nonzero |= iy[i * n0 + j];
        }
        if nonzero != 0 {
            mask |= 1u32 << i;
        }
    }
    mask
}
```

This matches libopus and keeps blocks 8 to 15 until the fold. Pull request #6 (wrapping onto bit
`i % 8`) appears to give the same final mask after the fold and would also remove the panic. Pull
request #1 (`if i < 8`) removes the panic but drops blocks 8 to 15 from the mask, which can differ
from libopus. Either way, a unit test with `b = 16` and a non-zero pulse in a block past 8 would pin
it, and a small fuzz target on `OpusDecoder::decode` built with overflow checks would catch this
class of defect; this one was found in minutes.

## Impact

- Any application that decodes packets from an untrusted peer (voice messages, calls, uploaded files)
  with overflow checks enabled can be stopped by a single packet. With `panic = "abort"` the whole
  process dies; otherwise the decoding thread unwinds.
- There is no memory-safety impact: the crate forbids `unsafe`.
- Builds without overflow checks do not panic on this packet.

## Related observation

While tracing this packet with `strace -e trace=openat` we saw two attempts to open
`/Users/tadeusz/Opus/Rasopus/.cursor/debug-bea564.log` (both `ENOENT`). That is the leftover debug
logging already described in issue #8; this packet is a short way to observe it.
