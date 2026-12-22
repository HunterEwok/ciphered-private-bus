#!/bin/sh
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: 2026 HunterEwok
#
# Proves the properties of bus.ivy with Ivy: the invariant holds at the start, every step keeps it,
# and every assertion inside a step holds. Prints one PASS or FAIL line for each check and at the
# end ALL PASS or SOME FAILED, with exit status 0 or 1.
#
#   sh models/bus-ivy/check_bus_ivy.sh [DIRECTORY]
#
# With DIRECTORY, writes there the whole output of the tool and a counterexample for each failure.
# MODEL names another model file than bus.ivy. Needs ivy_check of the package ms-ivy on the PATH.
set -eu

here=$(cd "$(dirname "$0")" && pwd)
model=${MODEL:-$here/bus.ivy}
model_name=$(basename "$model" .ivy)

if [ $# -gt 0 ]; then
    mkdir -p "$1"
    results=$(cd "$1" && pwd)
    keep_results=yes
else
    results=$(mktemp -d)
    keep_results=no
    trap 'rm -rf "$results"' EXIT
fi
tool_output=$results/ivy_check.out
tool_status=$results/ivy_check.status
check_lines=$results/checks.txt

# The interpreter that ivy_check runs under has its packages.
tool_python=$(sed -n '1s/^#!//p' "$(command -v ivy_check)")
"$tool_python" -c '
import importlib.metadata
import z3
print("Ivy (ms-ivy)", importlib.metadata.version("ms-ivy"))
print("Z3", z3.get_version_string())
'

# The hash of the code alone: a change of a comment or of blank space at the end of a line leaves it.
code_hash=$(sed -e 's/#.*//' -e 's/[[:space:]]*$//' "$model" | sed '/^$/d' | sha256sum |
    cut -d ' ' -f 1)
echo "model code sha256 $code_hash"

invariants=$(grep -c '^invariant ' "$model" || true)
steps=$(grep -c '^export ' "$model" || true)
assertions=$(grep -c '^ *assert ' "$model" || true)
start_states=1
expected=$(((steps + start_states) * invariants + assertions))
echo "conditions: $invariants, at the start and after each of $steps steps; assertions: $assertions"

# Reads the output of the tool line by line, so that a check is shown as soon as it is done, and
# prints "PASS STEP CONDITION". The tool gives an assertion by its line alone, so its name is read
# from the model. The line of each condition goes to the file of checks too.
print_checks() {
    step=
    while IFS= read -r text; do
        case $text in
            *'Initialization must establish the invariant'*) step=start ;;
            *'(internal) '*) step=${text##*'(internal) '} ;;
            *'in action '*' when called from '*)
                step=${text#*'in action '}
                step=${step%%' when called from '*}
                ;;
            *': line '*' PASS' | *': line '*' FAIL')
                result=${text##* }
                line=${text#*': line '}
                name=${line#*': '}
                name=${name%% *}
                line=${line%%:*}
                if [ "$name" = guarantee ]; then
                    name=$(sed -n "${line}s/.*assert \\[\\([a-z_0-9]*\\)\\].*/\\1/p" "$model")
                fi
                echo "$result $step $name $line" >>"$check_lines"
                echo "$result $step $name"
                ;;
        esac
    done
}

cd "$(dirname "$model")"
: >"$check_lines"
{
    status=0
    PYTHONUNBUFFERED=1 ivy_check "$model_name.ivy" 2>&1 || status=$?
    echo "$status" >"$tool_status"
} | tee "$tool_output" | print_checks

passed=$(grep -c '^PASS ' "$check_lines" || true)
failed=$(grep -c '^FAIL ' "$check_lines" || true)
echo "passed $passed, failed $failed, expected $expected"

if [ "$keep_results" = yes ] && [ "$failed" -gt 0 ]; then
    grep '^FAIL ' "$check_lines" | while read -r _ step name line; do
        filter=action=$step
        [ "$step" != start ] || filter=trace=true
        ivy_check trace=true "$filter" "assert=$model_name:$line" "$model_name.ivy" \
            </dev/null >"$results/counterexample-$step-$name.txt" 2>&1 || true
        echo "counterexample written: $step $name"
    done
fi

if [ "$(cat "$tool_status")" -eq 0 ] && [ "$(tail -n 1 "$tool_output")" = OK ] &&
    [ "$failed" -eq 0 ] && [ "$passed" -eq "$expected" ]; then
    echo "ALL PASS"
else
    grep -i 'error' "$tool_output" || true
    echo "SOME FAILED"
    exit 1
fi
