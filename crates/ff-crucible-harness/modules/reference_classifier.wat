;; Reference classifier for the public synthetic corpus (no secrets).
;; Deliberately exercises float ops, NaN production, now() and rand() so that the
;; cross-machine parity run covers the places determinism usually breaks.
;; Output: [label u8, conf_q16 u16 big-endian].
(module
  (import "ff" "now" (func $now (result i64)))
  (import "ff" "rand" (func $rand (result i64)))
  (import "ff" "input_len" (func $len (result i32)))
  (import "ff" "read_input" (func $read (param i32 i32) (result i32)))
  (import "ff" "emit" (func $emit (param i32 i32)))
  (memory (export "memory") 2)
  (global $acc (mut f64) (f64.const 0))
  (global $nan_bits (mut i64) (i64.const 0))
  (func (export "process") (result i32)
    (local $x f64) (local $d f64) (local $conf i32) (local $label i32) (local $i i32) (local $s f64)
    (drop (call $read (i32.const 0) (call $len)))
    ;; x = byte0 + small noise from byte1 and rand()
    (local.set $x (f64.convert_i32_u (i32.load8_u (i32.const 0))))
    (local.set $x (f64.add (local.get $x)
      (f64.mul (f64.sub (f64.convert_i32_u (i32.load8_u (i32.const 1))) (f64.const 127.5)) (f64.const 0.18))))
    (local.set $x (f64.add (local.get $x)
      (f64.mul (f64.convert_i64_s (i64.rem_s (call $rand) (i64.const 7))) (f64.const 0.5))))
    ;; float-heavy mixing loop: sqrt, div, fma-free arithmetic
    (local.set $i (i32.const 0))
    (loop $l
      (local.set $s (f64.add (local.get $s)
        (f64.sqrt (f64.add (f64.convert_i32_u (i32.load8_u (local.get $i))) (f64.const 1)))))
      (local.set $i (i32.add (local.get $i) (i32.const 1)))
      (br_if $l (i32.lt_u (local.get $i) (i32.const 16))))
    (global.set $acc (f64.add (global.get $acc) (f64.div (local.get $s) (f64.const 3))))
    ;; NaN payload must be canonical across CPUs
    (global.set $nan_bits (i64.xor (global.get $nan_bits)
      (i64.reinterpret_f64 (f64.div (f64.sub (local.get $x) (local.get $x)) (f64.const 0)))))
    (local.set $label (f64.gt (local.get $x) (f64.const 127.5)))
    (local.set $d (f64.abs (f64.sub (local.get $x) (f64.const 127.5))))
    ;; conf = 0.5 + min(d, 64)/128 -> Q16 (u16, saturating)
    (local.set $conf (i32.trunc_sat_f64_u (f64.mul
      (f64.add (f64.const 0.5) (f64.div (f64.min (local.get $d) (f64.const 63.99)) (f64.const 128)))
      (f64.const 65536))))
    (i32.store8 (i32.const 256) (local.get $label))
    (i32.store8 (i32.const 257) (i32.shr_u (local.get $conf) (i32.const 8)))
    (i32.store8 (i32.const 258) (local.get $conf))
    (i64.store (i32.const 512) (call $now))
    (i64.store (i32.const 520) (global.get $nan_bits))
    (call $emit (i32.const 256) (i32.const 3))
    (i32.const 0)))
