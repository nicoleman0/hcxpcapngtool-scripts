#!/bin/bash
# Check pcap files for crackable WPA handshakes/PMKIDs
# Uses hcxpcapngtool to determine if enough data exists for password cracking

DIR="${1:-.}"
TMPFILE=$(mktemp)
trap 'rm -f "$TMPFILE"' EXIT

GREEN='\033[0;32m'
RED='\033[0;31m'
YELLOW='\033[1;33m'
NC='\033[0m'

total=0
crackable=0
partial=0
empty=0

for pcap in "$DIR"/*.pcap; do
    [ -f "$pcap" ] || continue
    total=$((total + 1))
    fname=$(basename "$pcap")

    output=$(hcxpcapngtool -o "$TMPFILE" "$pcap" 2>&1)

    # Check what was found
    eapol_written=$(echo "$output" | grep -oP 'EAPOL pairs written to 22000 hash file\.*: \K\d+' || echo 0)
    pmkid_written=$(echo "$output" | grep -oP 'PMKID written to 22000 hash file\.*: \K\d+' || echo 0)
    eapol_pairs=$(echo "$output" | grep -oP 'EAPOL pairs \(best\)\.*: \K\d+' || echo 0)
    m1=$(echo "$output" | grep -oP 'EAPOL M1 messages \(total\)\.*: \K\d+' || echo 0)
    m2=$(echo "$output" | grep -oP 'EAPOL M2 messages \(total\)\.*: \K\d+' || echo 0)
    m3=$(echo "$output" | grep -oP 'EAPOL M3 messages \(total\)\.*: \K\d+' || echo 0)
    m4=$(echo "$output" | grep -oP 'EAPOL M4 messages \(total\)\.*: \K\d+' || echo 0)
    essid=$(echo "$output" | grep -oP 'ESSID \(total unique\)\.*: \K\d+' || echo 0)

    if [ "$eapol_written" -gt 0 ] 2>/dev/null || [ "$pmkid_written" -gt 0 ] 2>/dev/null; then
        crackable=$((crackable + 1))
        printf "${GREEN}[CRACKABLE]${NC} %-45s " "$fname"
        [ "$eapol_written" -gt 0 ] 2>/dev/null && printf "EAPOL:%s " "$eapol_written"
        [ "$pmkid_written" -gt 0 ] 2>/dev/null && printf "PMKID:%s " "$pmkid_written"
        printf "(M1:%s M2:%s M3:%s M4:%s)\n" "$m1" "$m2" "$m3" "$m4"
    elif [ "$eapol_pairs" -gt 0 ] 2>/dev/null || ([ "$m1" -gt 0 ] 2>/dev/null && [ "$m2" -gt 0 ] 2>/dev/null); then
        partial=$((partial + 1))
        printf "${YELLOW}[PARTIAL]${NC}   %-45s " "$fname"
        printf "pairs:%s (M1:%s M2:%s M3:%s M4:%s) - try --all flag\n" "$eapol_pairs" "$m1" "$m2" "$m3" "$m4"
    else
        empty=$((empty + 1))
        printf "${RED}[NO DATA]${NC}   %-45s " "$fname"
        if [ "$m1" -gt 0 ] 2>/dev/null; then
            printf "M1 only:%s (incomplete handshake)\n" "$m1"
        elif [ "$essid" -gt 0 ] 2>/dev/null; then
            printf "beacons only\n"
        else
            printf "no EAPOL data\n"
        fi
    fi
done

echo ""
echo "======================================="
echo "Total: $total | Crackable: $crackable | Partial: $partial | No data: $empty"
echo "======================================="
if [ "$partial" -gt 0 ]; then
    echo "Tip: For PARTIAL files, try: hcxpcapngtool --all -o hashes.22000 <file>"
fi
