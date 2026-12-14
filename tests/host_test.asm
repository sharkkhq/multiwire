// tests/host_test.asm — Dual-Arch + macOS (sysv_x64, aapcs64, darwin_a64) Verification Suite for Multiwire (MWR1)

if_abi darwin_a64
    org 0x100000000
    import "std/macho64_exe.asm" as mo_exe
    import "std/abi/darwin.asm" as dsys
else
    org 0x400000
    import "std/elf64_exe.asm" as elf_exe
    import "std/abi/linux.asm" as lsys
end
import "std/os/io.asm" as osio
import "multiwire/lib.asm" as mwr
import "tests/test_core.asm" as tc

ehdr:
if_abi darwin_a64
    emit mo_exe.hdr_minimal_bss(entry=_start, base=ehdr, text_end=text_end, file_end=file_end, bss_size=bss_end - bss_start)
else
    emit elf_exe.wx(entry=_start, text_end=text_end, mem_end=bss_end)
end

// ---- Contracts ----

contract print_str
    inputs    abi.arg0, abi.arg1
    outputs   none
    clobbers  abi.volatile_gp, flags
    stack_net 0
end

contract report_result
    inputs    abi.arg0, abi.arg1, abi.arg2
    outputs   none
    clobbers  abi.volatile_gp, flags
    stack_net 0
end

contract host_main
    inputs    none
    outputs   abi.ret0
    clobbers  abi.volatile_gp, flags
    stack_net 0
end

// ---- Entry Point ----

align 16
_start:
if_abi darwin_a64
    bl host_main
    mov x16, dsys.SYS_EXIT
    svc 0x80
    brk 0
elseif_arch aarch64
    bl host_main
    mov x8, lsys.SYS_EXIT_GROUP
    svc 0
    brk 0
else
    and rsp, -16
    call host_main
    mov rdi, rax
    mov eax, lsys.SYS_EXIT_GROUP
    syscall
    ud2
end

// ---- Helpers ----

// print_str(arg0=ptr, arg1=len)
align 16
print_str:
    do
        let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2
        frame save abi.lr, align 16
            a2 := a1
            a1 := a0
            a0 = osio.STDOUT_FD
            invoke osio.write_all
        end
        ret
    end

// report_result(arg0=name_ptr, arg1=name_len, arg2=rc)
align 16
report_result:
    do
        let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2
        let t0 @ abi.t0, t1 @ abi.t1
        let s_name @ abi.s0, s_len @ abi.s1, s_rc @ abi.s2
        frame save abi.lr, abi.s0, abi.s1, abi.s2, align 16
            s_name := a0
            s_len  := a1
            s_rc   := a2
            if s_rc:32 == 0 then
                addr @a0, s_pass
                a1 = 7
                invoke print_str
                a0 := s_name
                a1 := s_len
                invoke print_str
                addr @a0, s_nl
                a1 = 1
                invoke print_str
                addr @t0, n_pass
                t1 = mem64[t0]
                t1 += 1
                mem64[t0] = t1
            else
                addr @a0, s_fail
                a1 = 7
                invoke print_str
                a0 := s_name
                a1 := s_len
                invoke print_str
                addr @a0, s_rc
                a1 = 4
                invoke print_str
                addr @t0, rc_buf
                t1 := s_rc
                t1 &= 0xFF
                a0 = 0
                while t1 >=u 10 do
                    t1 -= 10
                    a0 += 1
                end
                a0 += 48
                mem8[t0 + 0] = a0
                t1 += 48
                mem8[t0 + 1] = t1
                a0 := t0
                a1 = 2
                invoke print_str
                addr @a0, s_nl
                a1 = 1
                invoke print_str
                addr @t0, n_fail
                t1 = mem64[t0]
                t1 += 1
                mem64[t0] = t1
            end
        end
        ret
    end

// ---- Main Test Driver ----

align 16
host_main:
    do
        let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2
        let r0 @ abi.ret0
        let t0 @ abi.t0, t1 @ abi.t1
        frame save abi.lr, align 16
            addr @a0, s_banner
            movi @a1, s_banner_e - s_banner
            invoke print_str

            // 1. Noise_IK + Anti-Amplification Cookie + AEAD Handover Ticket
            addr @a0, test_arena
            invoke tc.test_1_noise_ik_cookie_ticket
            a2 := r0
            addr @a0, tn_1
            movi @a1, tn_1_e - tn_1
            invoke report_result

            // 2. Noise_XX Mutual Discovery Handshake + Cookie
            addr @a0, test_arena
            invoke tc.test_2_noise_xx
            a2 := r0
            addr @a0, tn_2
            movi @a1, tn_2_e - tn_2
            invoke report_result

            // 3. 256-Bit Replay Window Boundaries + Anti-Poisoning
            addr @a0, test_arena
            invoke tc.test_3_replay_window
            a2 := r0
            addr @a0, tn_3
            movi @a1, tn_3_e - tn_3
            invoke report_result

            // 4. Live Key-Phase Ratchet + Out-of-Order 5000 ms Grace Scrub
            addr @a0, test_arena
            invoke tc.test_4_rekey_grace
            a2 := r0
            addr @a0, tn_4
            movi @a1, tn_4_e - tn_4
            invoke report_result

            // 5. RAW / LZ4 / ZSTD Datagram Round-Trips + > 1200 B MTU Rejection
            addr @a0, test_arena
            invoke tc.test_5_codecs_mtu
            a2 := r0
            addr @a0, tn_5
            movi @a1, tn_5_e - tn_5
            invoke report_result

            // 6. Zero-HOL Proof (Ch 5 ZSTD Bulk Drop vs Ch 0 & Ch 2 Immediate Delivery + SACK)
            addr @a0, test_arena
            invoke tc.test_6_zero_hol_zstd
            a2 := r0
            addr @a0, tn_6
            movi @a1, tn_6_e - tn_6
            invoke report_result

            // 7. Westwood+ Congestion Pacer ACK & Loss Steps
            addr @a0, test_arena
            invoke tc.test_7_pacer
            a2 := r0
            addr @a0, tn_7
            movi @a1, tn_7_e - tn_7
            invoke report_result

            // 8. BitWriter / BitReader Fuzz-Edge Round-Trip & Bounds Exhaustion
            addr @a0, test_arena
            invoke tc.test_8_bitpack
            a2 := r0
            addr @a0, tn_8
            movi @a1, tn_8_e - tn_8
            invoke report_result

            // 9. Adversarial Security Regression Suite
            addr @a0, test_arena
            invoke tc.test_9_adversarial_regressions
            a2 := r0
            addr @a0, tn_9
            movi @a1, tn_9_e - tn_9
            invoke report_result

            // Summary & exit code
            addr @t0, n_fail
            t1 = mem64[t0]
            if t1 ~= 0 then
                addr @a0, s_some_fail
                movi @a1, s_some_fail_e - s_some_fail
                invoke print_str
                r0 = 1
            else
                addr @a0, s_all_ok
                movi @a1, s_all_ok_e - s_all_ok
                invoke print_str
                r0 = 0
            end
        end
        ret
    end

// ---- Emitted Library Code ----
emit osio.text
emit mwr.text
emit tc.text

// ---- Test Strings ----
s_banner:    byte "=== Multiwire (MWR1) Native Host Verification ===\n"
s_banner_e:
s_pass:      byte "[PASS] "
s_fail:      byte "[FAIL] "
s_rc:        byte " rc="
s_nl:        byte "\n"
s_all_ok:    byte "=== ALL 9 MULTIWIRE TESTS PASSED ===\n"
s_all_ok_e:
s_some_fail: byte "=== SOME MULTIWIRE TESTS FAILED ===\n"
s_some_fail_e:

tn_1: byte "1. Noise_IK handshake + <256B reject + 64B BLAKE3 retry cookie + AEAD handover ticket"
tn_1_e:
tn_2: byte "2. Noise_XX 3-message mutual handshake + stateless retry cookie"
tn_2_e:
tn_3: byte "3. 256-bit replay window boundaries (0, 255, 256, shift 300) + tamper anti-poisoning"
tn_3_e:
tn_4: byte "4. Live key-phase ratchet under OOO delivery + 5000ms rx_key_prev grace scrub"
tn_4_e:
tn_5: byte "5. RAW / LZ4 / ZSTD datagram round-trips + >1200B MTU rejection"
tn_5_e:
tn_6: byte "6. Zero-HOL proof: Ch 5 ZSTD bulk frag #2 drop vs Ch 0/Ch 2 immediate delivery + SACK"
tn_6_e:
tn_7: byte "7. Westwood+ congestion pacer ACK / RTT / BWE / loss step test"
tn_7_e:
tn_8: byte "8. BitWriter / BitReader fuzz-edge round-trip (1, 7, 13, 32, 64 bits + varints + bounds)"
tn_8_e:
tn_9: byte "9. Adversarial security regressions (frag bounds, frag#0 drop, rekey guard, ZSTD scratch, pacer, SACK)"
tn_9_e:

text_end:
if_abi darwin_a64
    align 0x4000
else
    align 0x1000
end
file_end:

region bss, address=file_end
bss_start:
    n_pass:     reserve u64, align=8
    n_fail:     reserve u64, align=8
    rc_buf:     reserve u8[8], align=8
    test_arena: reserve u8[tc.TEST_ARENA_BYTES], align=16
bss_end:
end
