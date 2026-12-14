// tests/exe_smoke.asm — Dual-Arch EXE1 Smoke Binary importing multiwire/lib.asm

import "multiwire/lib.asm" as mwr
import "multiwire/bitpack.asm" as bpk
import "multiwire/pacer.asm" as pcr
import "multiwire/transport.asm" as trp
import "multiwire/channels.asm" as chn

export _start

region bss, write, nobits, align=16
    smoke_bw:   reserve u8[bpk.BitWriter.SIZE]
    smoke_buf:  reserve u8[64]
    smoke_pc:   reserve u8[pcr.MwrCongestionState.SIZE]
    smoke_win:  reserve u8[trp.MwrReplayWindow.SIZE]
    smoke_sack: reserve u8[chn.MwrSackWindow.SIZE]
end

region text, exec, align=16
_start:
    do
        let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2
        frame save abi.lr, align 16
            addr @a0, smoke_bw
            addr @a1, smoke_buf
            a2 = 64
            invoke bpk.bitw_init

            addr @a0, smoke_bw
            movi @a1, 0xCAFE
            a2 = 16
            invoke bpk.bitw_write_bits

            addr @a0, smoke_pc
            movi @a1, 1000000
            movi @a2, 65536
            invoke pcr.mwr_pacer_init

            addr @a0, smoke_win
            invoke trp.mwr_replay_init

            addr @a0, smoke_sack
            invoke chn.mwr_sack_init
        end
        ret
    end
    emit mwr.text
end
