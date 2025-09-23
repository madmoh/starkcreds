#!/bin/bash

if [ "$#" -ne 2 ]; then
    echo "Usage: $0 <input_csv_file> <phase>"
    exit 1
fi

INPUT_FILE=$1
PHASE=$2

awk -F, -v phase="$PHASE" '
BEGIN {OFS=","}
NR == 1 {print; next}
$6 == phase {
    time = $7
    if (time ~ /µs$/) {
        sub(/µs$/, "", time)
        time = time / 1000000
    } else if (time ~ /ms$/) {
        sub(/ms$/, "", time)
        time = time / 1000
    } else if (time ~ /s$/) {
        sub(/s$/, "", time)
    }
    $7 = sprintf("%.9f", time)
    print
}' "$INPUT_FILE"
