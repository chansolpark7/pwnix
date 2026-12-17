"""Raw /proc/pid/maps reader shared by gdb_agent and librun."""


def raw_maps(pid):
    out = []
    with open("/proc/%d/maps" % pid) as f:
        for line in f:
            p = line.split(None, 5)
            lo, hi = (int(x, 16) for x in p[0].split("-"))
            out.append(dict(lo=lo, hi=hi, perm=p[1], offset=int(p[2], 16),
                            path=p[5].strip() if len(p) > 5 else ""))
    return out
