#!/bin/sh
set -eu
bin=$1
dir=$(mktemp -d)
trap 'rm -rf "$dir"' EXIT
file=$dir/input.pcap
demo=examples/demo.pcap
count=0

run() {
    expected=$1
    shift
    code=0
    "$bin" "$@" >"$dir/out" 2>"$dir/err" || code=$?
    if [ "$code" -ne "$expected" ] || grep -Eq 'Sanitizer|runtime error:' "$dir/err"; then
        echo "FAILED $* (status $code, expected $expected)"
        cat "$dir/out" "$dir/err"
        exit 1
    fi
    count=$((count+1))
}
has() {
    grep -Fq "$1" "$dir/$2" || { echo "Missing $1"; cat "$dir/$2"; exit 1; }
}
patch() {
    printf '%b' "$2" | dd of="$file" bs=1 seek="$1" conv=notrunc 2>/dev/null
}

run 0 "$demo"
has 'packets=7 bytes=446 IPv4=4 IPv6=3' out
has 'TCP=2 UDP=2 ICMP=1 ICMPv6=2 OTHER=0' out
has '192.0.2.10:51000 -> 198.51.100.5:443 flags=0x02' out
has '[2001:db8::1]:53500 -> [2001:db8::2]:9000' out
has 'type=129 code=0' out
run 0 --proto tCp --ip 198.51.100.5 "$demo"
has 'packets=2 bytes=120' out
run 0 --ip 2001:0db8:0:0:0::1 --proto udp "$demo"
has 'packets=1 bytes=74' out
run 0 --proto ipv6 --summary "$demo"
has 'packets=3 bytes=206' out
test "$(wc -l < "$dir/out")" -eq 3
run 0 --ip 192.0.2.99 "$demo"
has 'packets=0 bytes=0' out
run 0 --proto icmp examples/demo.pcap
has 'packets=1 bytes=60' out
run 0 --proto icmpv6 examples/big-ns.pcap
has '1700000000.020000000' out
has 'packets=2 bytes=132' out
run 2 examples/broken.pcap
has 'records=4 truncated=1 malformed=1 incomplete=1' out
has 'packets=2 bytes=134' out
has 'offset 306: truncated record data' err
has 'invalid UDP length' err
run 1 --ip a.b.c "$demo"
run 1 --proto xyz "$demo"
run 1 --proto tcp --proto udp "$demo"
run 1 "$dir/absent"
run 1 --ip
run 1
run 0 --help
for n in 0 1 23 24 25 39 40 99 100; do
    head -c "$n" "$demo" >"$file"
    case "$n" in
        0|1|23) run 1 "$file"; has 'truncated PCAP header' err ;;
        24|100) run 0 "$file" ;;
        25|39) run 2 "$file"; has 'truncated record header' err ;;
        *) run 2 "$file"; has 'truncated record data' err ;;
    esac
done
patch 0 '\0115\0074\0262\0241'
run 0 "$file"
has '1700000000.000010000' out
head -c 24 examples/big-ns.pcap >"$file"
patch 0 '\0241\0262\0303\0324'
run 0 "$file"
patch 0 '\0012\0015\0015\0012'
run 1 "$file"
has 'PCAPNG' err
cp "$demo" "$file"
patch 0 'oops'
run 1 "$file"
cp "$demo" "$file"
patch 4 '\0003'
run 1 "$file"
cp "$demo" "$file"
patch 20 '\0145'
run 1 "$file"
cp "$demo" "$file"
patch 16 '\0000\0000'
run 1 "$file"
cp "$demo" "$file"
patch 16 '\0040\0000'
run 2 "$file"
has 'exceeds snaplen' err
cp "$demo" "$file"
patch 28 '\0377\0377\0377\0377'
run 2 "$file"
has 'invalid timestamp' err
has 'packets=6' out
cp "$demo" "$file"
patch 32 '\0377\0377\0377\0377'
run 2 "$file"
has 'incomplete=1' out
cp "$demo" "$file"
patch 36 '\0001'
run 2 "$file"
has 'exceeds original' err
cp "$demo" "$file"
patch 36 '\0100'
run 0 "$file"
has '[truncated]' out
has 'packets=7' out
printf 'PASS  CLI: %d runs\n' "$count"
