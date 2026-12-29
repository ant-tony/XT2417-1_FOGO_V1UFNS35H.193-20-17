"""Offline decoder for the raw per-CPU ftrace ring pages captured by --kmem-probe."""
import collections
import struct
import sys
from pathlib import Path

D = Path(sys.argv[1])
meta = dict(line.split("=", 1) for line in (D / "kmem_probe.meta").read_text().splitlines() if "=" in line)
me = int(meta["pid"])
records = []
for cpu in range(8):
    p = D / f"kmem_probe_cpu{cpu}.raw"
    b = p.read_bytes()
    assert len(b) % 4096 == 0
    for base in range(0, len(b), 4096):
        commit = struct.unpack_from("<Q", b, base + 8)[0]
        o = base + 16
        end = min(base + 16 + commit, base + 4096)
        while o + 4 <= end:
            hdr = struct.unpack_from("<I", b, o)[0]
            tl = hdr & 31
            td = hdr >> 5
            if tl == 29:
                if not td:
                    break
                total = 4 + struct.unpack_from("<I", b, o + 4)[0]
                kind = 29
            elif tl in (30, 31):
                total = 8
                kind = tl
            elif tl == 0:
                total = 4 + struct.unpack_from("<I", b, o + 4)[0]
                kind = 0
            else:
                total = 4 + tl * 4
                kind = 1
            if total < 4 or o + total > end:
                break
            if kind in (0, 1):
                p0 = o + (8 if tl == 0 else 4)
                if p0 + 8 <= o + total:
                    evt, flags, preempt = struct.unpack_from("<HBB", b, p0)
                    pid = struct.unpack_from("<i", b, p0 + 4)[0]
                    records.append((cpu, evt, total, pid, o + total, b[p0:p0 + total - (p0 - o)]))
            o += total

hist = collections.Counter((r[1], r[2], r[3] == me) for r in records)
print("records", len(records), "self(pid=%d)" % me)
print("hist (evt_id, total_len, pid_is_me) -> n")
for k, v in sorted(hist.items(), key=lambda kv: -kv[1])[:30]:
    print(" ", k, v)

def u64(payload, off):
    return struct.unpack_from("<Q", payload, off)[0]

# Allocation event record is total=48 (32 bytes event payload after trace_entry).
# Its trace_entry is first 8 bytes; event starts at payload offset 8.
allocs = []
frees = []
for cpu, evt, total, pid, end, payload in records:
    if total == 52 and len(payload) >= 44:
        # bytes_req is payload offset 24, bytes_alloc 32, call_site 8, ptr16
        try:
            call_site, ptr, req, got, gfp = struct.unpack_from("<QQQQI", payload, 8)
        except struct.error:
            continue
        allocs.append((cpu, pid, evt, call_site, ptr, req, got, gfp))
    elif total == 28 and len(payload) >= 24:
        try:
            call_site, ptr = struct.unpack_from("<QQ", payload, 8)
        except struct.error:
            continue
        frees.append((cpu, pid, evt, call_site, ptr))
print("alloc records", len(allocs), "free records", len(frees))
print("alloc requests:", collections.Counter((a[5], a[6]) for a in allocs).most_common(20))
print("self alloc count", sum(1 for a in allocs if a[1] == me))
print("self alloc req top", collections.Counter((a[5], a[6]) for a in allocs if a[1] == me).most_common(12))
print("frees by event", collections.Counter(f[2] for f in frees))
print("self free event/ptr count", sum(1 for f in frees if f[1] == me))

# Input_dev comes from kmem_cache_alloc_trace(size 0x618) -> trace kmalloc req=1560.
in_candidates = [a for a in allocs if a[5] == 0x618 or a[6] == 0x618]
print("alloc matches req or alloc == 0x618:", [(a[0], a[1], hex(a[3]), hex(a[4]), a[5], a[6]) for a in in_candidates[:30]])
# frees of pointer values matching input candidates; free event total=28.
freed_ptrs = {f[4] for f in frees}
print("candidate input ptrs freed:", [(hex(a[4]), sum(1 for f in frees if f[4] == a[4])) for a in in_candidates])
for a in in_candidates:
    hits = [x for x in allocs if x[4] == a[4] and x is not a]
    print("realloc hits for", hex(a[4]), "count", len(hits), [(x[0], x[1], x[2], x[5], x[6]) for x in hits[:12]])
print("spray alloc examples req~2048:")
sp = [a for a in allocs if a[5] >= 1600 and a[5] <= 2048]
print(" count", len(sp), "unique req", collections.Counter(a[5] for a in sp).most_common(12), "unique ptrs", len({a[4] for a in sp}))
print(" top allocation ptrs overlap input candidates:", len({a[4] for a in sp} & {a[4] for a in in_candidates}))

# Also report all self allocations in chronological order per CPU near free.
print("self alloc req histogram (req,bytes_alloc):")
for k, v in collections.Counter((a[5], a[6]) for a in allocs if a[1] == me).most_common(20):
    print(" ", k, v)

print("\nself req=2048 allocations by cpu:", collections.Counter(a[0] for a in allocs if a[1] == me and a[5] == 2048))
print("self req=240 allocations by cpu:", collections.Counter(a[0] for a in allocs if a[1] == me and a[5] == 240))
print("\nINTERESTING POINTER TIMELINE (CPU0 records in ring order):")
interesting = {a[4] for a in in_candidates}
ci = 0
for cpu, evt, total, pid, end, payload in records:
    if cpu != 0:
        continue
    if total == 52 and len(payload) >= 44:
        site, ptr, req, got, gfp = struct.unpack_from("<QQQQI", payload, 8)
        if ptr in interesting or req == 0x618:
            tag = "INPUT" if req == 0x618 else "REUSE"
            print(f" alloc#{ci:5d} evt={evt} pid={pid} site={site:#x} ptr={ptr:#x} req={req} got={got} gfp={gfp:#x} [{tag}]")
    elif total == 28 and len(payload) >= 24:
        site, ptr = struct.unpack_from("<QQ", payload, 8)
        if ptr in interesting:
            print(f"          FREE  evt={evt} pid={pid} site={site:#x} ptr={ptr:#x}")
    if total == 52 and len(payload) >= 44:
        ci += 1

print("\nFor each input allocation: all events with same pointer, cpu/evt/pid/req or FREE")
for a in in_candidates:
    ptr = a[4]
    print("ptr", hex(ptr), "allocated pid", a[1])
    for cpu, evt, total, pid, end, payload in records:
        if total == 52 and len(payload) >= 44:
            site, p2, req, got, gfp = struct.unpack_from("<QQQQI", payload, 8)
            if p2 == ptr:
                print(f"  cpu{cpu} ALLOC evt{evt} pid{pid} req{req} got{got} gfp{gfp:#x} site{site:#x}")
        elif total == 28 and len(payload) >= 24:
            site, p2 = struct.unpack_from("<QQ", payload, 8)
            if p2 == ptr:
                print(f"  cpu{cpu} FREE  evt{evt} pid{pid} site{site:#x}")
