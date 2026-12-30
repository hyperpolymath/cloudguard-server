#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 Jonathan D.A. Jewell (hyperpolymath) <j.d.a.jewell@open.ac.uk>
#
# scan-dangerous.sh — flag dangerous/unsafe constructs USED in proof code.
#
# Dangerous constructs (believe_me, assert_total, assert_smaller, postulate, sorry, Admitted,
# unsafeCoerce, Obj.magic) escape the proof obligation and must not appear in
# real proofs.  BUT the previous `proof-scan-dangerous` recipe grepped raw
# lines, so a comment that merely NAMED a banned construct —
#     -- All proofs MUST be constructive (no believe_me, no assert_total).
# — tripped the gate.  A check that fires on its own documentation is a
# false-positive gate: it cries wolf, trains people to override it (violating
# "squabble, don't bypass"), and wired into CI it turns the tree red for
# nothing.  This version blanks comments and strings first, so only real usage is flagged.
#
# Some constructs are dangerous in one language only, and are matched as whole
# words there: `partial`/`covering` (Idris2), `axiom`/`admit`/`native_decide`
# (Lean4), `Axiom`/`Parameter`/`Conjecture`/`admit` (Coq).
#
# ALLOWED AXIOMS. A repository that states an axiom on purpose lists it, by name
# and with a reason, in verification/proofs/ALLOWED-AXIOMS, one per line:
#     <path from the repo root>|<axiom name>|<reason>
# It is then printed on every run, not refused. Only a declaration of one named
# Lean4 `axiom` or Coq `Axiom`/`Parameter`/`Conjecture` can be allowed. An entry
# with no reason, or that matches no axiom in its file, fails.
#
# NOT SEEN: axioms that an imported library declares, and a Coq `Variable` or
# `Hypothesis` outside a section. Those need the prover's own axiom report.
#
# Comment syntax handled: `--` line + `{- -}` block (Idris2/Agda), `--` line +
# `/- -/` block (Lean4), `(* *)` block (Coq).  Comment bodies are blanked in place, so reported line
# numbers still match the source.
#
# Usage: scan-dangerous.sh [FILE...]   (paths relative to the repo root)
#   With no arguments it scans every proof file under verification/proofs/.
#   check-proofs.sh passes each gated module, so files outside that tree
#   (the coaptation core) are scanned too.
#
# Exit: 0 = clean; 1 = a proof uses a dangerous construct in code.

set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."

PATTERNS='believe_me|assert_total|assert_smaller|postulate|sorry|Admitted|unsafeCoerce|Obj[.]magic'
ALLOWED=verification/proofs/ALLOWED-AXIOMS
dangerous=0

# The patterns for one file: the shared ones, plus its language's own words.
patterns_for() {
  local file="$1" words='' edge="[^A-Za-z0-9_']"
  case "${file##*.}" in
    idr)  words='partial|covering' ;;
    lean) words='axiom|admit|native_decide|decide[[:space:]]*[+]native' ;;
    v)    words='Axioms?|Parameters?|Conjectures?|admit' ;;
    *)    ;; # the shared patterns only
  esac
  printf '%s' "$PATTERNS${words:+|(^|$edge)($words)($edge|\$)}"
}

# allowed_axioms FILE MATCHES — print the matches that stay refused; report each
# allowed axiom, and each bad ALLOWED-AXIOMS entry for FILE, on stderr.
allowed_axioms() {
  local file="${1#./}" matches="$2" line text name rest path entry reason used='' decl
  case "$file" in
    *.lean) decl='^[[:space:]]*axiom[[:space:]]+([^][:space:](){}:,]+)(.*)$' ;;
    *.v)    decl='^[[:space:]]*(Axiom|Parameter|Conjecture)[[:space:]]+([^][:space:](){}:,]+)[[:space:]]*(:.*)$' ;;
    *)      printf '%s' "$matches"; return 0 ;;
  esac
  while IFS= read -r line; do
    text="${line#*:}"; reason=''
    if [[ "$text" =~ $decl ]]; then
      name="${BASH_REMATCH[-2]}"; rest="${BASH_REMATCH[-1]}"
      # A second construct on the same line must not ride along.
      if [[ -f "$ALLOWED" ]] && ! grep -qE "$(patterns_for "$file")" <<<"$rest"; then
        while IFS='|' read -r path entry reason || [[ -n "$path" ]]; do
          if [[ "$path" == "$file" && "$entry" == "$name" && -n "${reason//[[:space:]]/}" ]]; then break; fi
          reason=''
        done <"$ALLOWED"
      fi
    fi
    if [[ -n "$reason" ]]; then
      used+="|$name|"
      echo "  ALLOWED AXIOM: $file: $name -- ${reason#"${reason%%[![:space:]]*}"}" >&2
    elif [[ -n "$line" ]]; then
      printf '%s\n' "$line"
    fi
  done <<<"$matches"
  if [[ -f "$ALLOWED" ]]; then
    while IFS='|' read -r path entry reason || [[ -n "$path" ]]; do
      if [[ "$path" == "$file" && "$used" != *"|$entry|"* ]]; then
        printf '%s: entry "%s" has no reason, or names no axiom that can be allowed here\n' "$ALLOWED" "$entry"
      fi
    done <"$ALLOWED"
  fi
}

# Blank comment and string content while preserving line count (so grep -n stays
# accurate). This is a small lexer, not a parser: it has to know where each
# comment and string ends, or one of them hides the code after it. The four
# provers differ, so each rule here follows what that compiler does:
#   - Idris2 and Coq read string literals inside block comments; Agda and Lean4
#     do not. Idris2 also reads character literals there, and `--` comments out
#     the rest of its line, `-}` included.
#   - Code inside a string interpolation is code, and stays visible.
#   - Lean4 string text stays visible too: macros such as throwError interpolate
#     without a marker.
# Where a token is ambiguous it is left visible, so a doubt fails the gate.
strip_comments() {
  local ext="${1##*.}" lc bo bc
  case "$ext" in
    idr|agda)      lc='--'; bo='{-'; bc='-}' ;;   # line + block comments
    lean)          lc='--'; bo='/-'; bc='-/' ;;   # line + block comments
    v)             lc='';   bo='(*'; bc='*)' ;;   # Coq block comments only
    *)             lc='';   bo='';   bc=''   ;;
  esac
  awk -v patterns="$(patterns_for "$1")" -v ext="$ext" -v lc="$lc" -v bo="$bo" -v bc="$bc" '
    function at(s) { return s != "" && substr(line, i, length(s)) == s }
    # The length of the character literal starting at i, or 0.
    function char_lit(   j) {
      if (substr(line, i, 1) != q) return 0
      if (substr(line, i + 1, 1) != "\\") return substr(line, i + 2, 1) == q ? 3 : 0
      j = index(substr(line, i + 3), q)
      return j > 0 ? j + 3 : 0
    }
    # blk: block comment depth. cstr: inside a string inside a comment.
    # in_str[d]: inside a string at interpolation depth d; hashes, triple, raw and
    # interp describe it. braces[d]: open braces of the code at depth d.
    BEGIN { blk = 0; cstr = 0; d = 0; in_str[0] = 0; braces[0] = 0; q = sprintf("%c", 39) }
    {
      line = $0; out = ""; i = 1; n = length(line)
      while (i <= n) {
        c = substr(line, i, 1)
        if (cstr) {
          if (ext == "idr" && c == "\\") i += 2
          else { if (c == "\"") cstr = 0; i++ }
          continue
        }
        if (blk) {                                  # block comments nest
          if (at(bc)) { blk--; i += 2; continue }
          if (at(bo)) {
            blk++; i += 2
            if (ext == "idr") {                     # `{--}` closes where nested
              while (substr(line, i, 1) == "-") i++
              if (substr(line, i, 1) == "}") { blk--; i++ }
            }
            continue
          }
          if (ext == "v" && c == "\"") { cstr = 1; i++; continue }
          if (ext == "idr") {
            if (c == "\"") { cstr = 1; i++; continue }
            len = char_lit()
            if (len) { i += len; continue }
            if (at("--")) {                         # dashes: close, or a line comment
              while (substr(line, i, 1) == "-") i++
              if (substr(line, i, 1) == "}") { blk--; i++; continue }
              break
            }
          }
          i++
          continue
        }
        if (in_str[d]) {
          esc = "\\" hashes[d]
          close_q = (triple[d] ? "\"\"\"" : "\"") hashes[d]
          keep = (ext == "lean")
          if (ext == "idr" && at(esc "{"))             { i += length(esc) + 1; open = 1 }
          else if (ext == "lean" && interp[d] && c == "{") { i++; open = 1 }
          else open = 0
          if (open) { out = out " "; d++; in_str[d] = 0; braces[d] = 0 }
          else if (ext != "v" && !raw[d] && at(esc))   { if (keep) out = out substr(line, i, length(esc) + 1); i += length(esc) + 1 }
          else if (at(close_q))                        { i += length(close_q); in_str[d] = 0; out = out "\"" }
          else { if (keep) out = out c; i++ }
          continue
        }
        prev = i > 1 ? substr(line, i - 1, 1) : ""
        if (at(bo)) {
          blk = 1; i += 2; out = out " "
          if (ext == "idr") while (substr(line, i, 1) == "-") i++
          continue
        }
        # An Idris2 documentation comment, only where a line starts with it.
        if (ext == "idr" && at("|||") && substr(line, 1, i - 1) ~ /^[ \t]*$/) break
        # A line comment, unless `--` ends an operator (Idris2, Lean4) or a name
        # (Agda), or is followed by `}` (Idris2).
        if (at(lc) && !(ext == "idr" && (prev ~ /[!#$%&*+.\/<=>?@^|~:\\]/ || substr(line, i) ~ /^--+[}]/)) && !(ext == "agda" && prev !~ /^[ \t(){};.]?$/)) break
        # A Lean4 quoted name may hold quotes and comment openers.
        if (ext == "lean" && at("«")) {
          j = index(substr(line, i), "»")
          if (j > 0) { len = j - 1 + length("»"); out = out substr(line, i, len); i += len; continue }
        }
        # A character literal, so that a quoted quote opens no string. A prime
        # after a name character is part of the name. Coq has no such literal.
        if (ext != "v" && prev !~ /[A-Za-z0-9_\047]/) {
          len = char_lit()
          if (len) { i += len; out = out " "; continue }
        }
        # A string, with the leading # marks of a raw one (Idris2, Lean4).
        h = ""; k = i
        if (ext == "idr" || (ext == "lean" && prev == "r")) while (substr(line, k, 1) == "#") { h = h "#"; k++ }
        if (substr(line, k, 1) == "\"") {
          triple[d] = (ext == "idr" && substr(line, k, 3) == "\"\"\"")
          raw[d] = (ext == "lean" && prev == "r")
          interp[d] = (ext == "lean" && prev == "!")
          hashes[d] = h; in_str[d] = 1; out = out "\""
          i = k + (triple[d] ? 3 : 1)
          continue
        }
        if (d > 0 && c == "{") braces[d]++
        if (d > 0 && c == "}") {
          if (braces[d] == 0) { d--; i++; out = out " "; continue }
          braces[d]--
        }
        out = out c; i++
      }
      # Only a triple-quoted, Lean4 or Coq string may run onto the next line.
      if (in_str[d] && !triple[d] && (ext == "idr" || ext == "agda")) in_str[d] = 0
      if (out ~ patterns) print NR ":" out
    }' "$1"
}

if [[ $# -eq 0 && -d verification/proofs ]]; then
  list="$(mktemp)"
  trap 'rm -f "$list"' EXIT
  find verification/proofs \( -name '*.idr' -o -name '*.lean' -o -name '*.agda' -o -name '*.v' \) \
    -not -path '*/build/*' -print0 > "$list"
  mapfile -d '' -t files < "$list"
  set -- "${files[@]}"
fi

for f in "$@"; do
  if [[ ! -f "$f" || ! -r "$f" ]]; then
    echo "FAIL: cannot scan $f as a readable regular file." >&2
    exit 1
  fi
  matches="$(allowed_axioms "$f" "$(strip_comments "$f")")"
  if [ -n "$matches" ]; then
    echo "  DANGEROUS (used in code): $f"
    printf '%s\n' "$matches" | sed 's/^/    /'
    dangerous=$((dangerous + 1))
  fi
done

echo
if [ "$dangerous" -gt 0 ]; then
  echo "FAIL: $dangerous file(s) use dangerous constructs in proof CODE (not comments)"
  exit 1
fi
echo "PASS: no dangerous constructs used in proof code"
