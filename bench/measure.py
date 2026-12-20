#!/usr/bin/env python3
"""measure.py: run a command N times, report best/median wall time and peak RSS (via wait4).
usage: measure.py [-n N] [--out FILE] -- CMD ARGS...    (stdout goes to FILE or /dev/null)"""
import os, sys, time, subprocess, statistics

def run_once(cmd, out):
    fd = os.open(out, os.O_WRONLY | os.O_CREAT | os.O_TRUNC) if out else os.open(os.devnull, os.O_WRONLY)
    t = time.perf_counter()
    p = subprocess.Popen(cmd, stdout=fd, stderr=subprocess.DEVNULL)
    _, status, ru = os.wait4(p.pid, 0)
    dt = time.perf_counter() - t
    os.close(fd)
    return dt, ru.ru_maxrss, os.waitstatus_to_exitcode(status)

def measure(cmd, n=3, out=None):
    res = [run_once(cmd, out) for _ in range(n)]
    ts = [r[0] for r in res]
    return dict(best=min(ts), median=statistics.median(ts), rss_kb=max(r[1] for r in res), rc=res[-1][2], runs=n)

if __name__ == '__main__':
    a = sys.argv[1:]; n = 3; out = None
    while a and a[0] != '--':
        if a[0] == '-n': n = int(a[1]); a = a[2:]
        elif a[0] == '--out': out = a[1]; a = a[2:]
        else: break
    if a and a[0] == '--': a = a[1:]
    r = measure(a, n, out)
    print('best %.3fs median %.3fs peak_rss %.1f MB rc=%d' % (r['best'], r['median'], r['rss_kb'] / 1024, r['rc']))
