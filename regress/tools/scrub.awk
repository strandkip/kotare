#
# Copyright (c) 2026 Joe Abley
#
# Permission to use, copy, modify, and distribute this software for any
# purpose with or without fee is hereby granted, provided that the above
# copyright notice and this permission notice appear in all copies.
#
# THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
# WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
# MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
# ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
# WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
# ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
# OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
#
# Where any part of this software is not protected by copyright, the
# author claims no rights in it, and anyone may use, copy, modify and
# distribute it for any purpose without restriction. The disclaimer
# above applies to it too.
#
#
# scrub.awk: keep a report message's own headers, pass the text in it
# through tui(1), and re-encode the parts that carry text.  Used by
# mkcase.sh; see there.
#
# Environment: SCRUB_TMP (a private scratch directory, holding "tui",
# a script that runs tui(1) as a filter) and SCRUB_TOOLS (the directory
# holding rezip.sh).  Commands name them as "$SCRUB_TMP" and so on, for
# the shell to expand, so that no path is pasted into a command line
# unquoted.  Base64 parts of
# type text/*, gzip or zip are decoded, passed through tui and
# re-encoded, and so are RFC 2047 encoded words in "B" form.  Encodings
# that would hide a name from tui, or from mkcase.sh's checks, stop the
# run.

BEGIN {
  split("from to cc reply-to subject date message-id mime-version " \
      "content-type content-transfer-encoding content-disposition " \
      "content-id content-description", k, " ")
  for (i in k)
    keep[k[i]] = 1
  tmp = ENVIRON["SCRUB_TMP"]
  if (tmp == "" || ENVIRON["SCRUB_TOOLS"] == "")
    fail("SCRUB_TMP and SCRUB_TOOLS must be set")
  tui = "sh \"$SCRUB_TMP/tui\""
  state = "top"
  nb = 0
  nh = 0
}

# Pass s through tui and return the result.
function rewrite(s,    f)
{
  f = tmp "/seg"
  printf "%s\n", s > f
  close(f)
  return capture(tui " < \"$SCRUB_TMP/seg\"")
}

function fail(msg)
{
  print "scrub.awk: " msg > "/dev/stderr"
  failed = 1
  exit 3
}

function param(h, name,    l, i, v)
{
  l = tolower(h)
  i = index(l, name "=")
  if (i == 0)
    return ""
  v = substr(h, i + length(name) + 1)
  if (substr(v, 1, 1) == "\"") {
    v = substr(v, 2)
    return substr(v, 1, index(v, "\"") - 1)
  }
  sub(/[;[:space:]].*/, "", v)
  return v
}

# Run cmd and return its output as one string, lines joined by "\n".
function capture(cmd,    l, s, sep)
{
  s = ""
  sep = ""
  while ((cmd | getline l) > 0) {
    s = s sep l
    sep = "\n"
  }
  close(cmd)
  return s
}

# Rewrite a header, decoding and re-encoding each =?charset?B?...?= word.
function rewrite_header(h,    out, word, pre, cs, f)
{
  if (h ~ /=\?[^?]*\?[Qq]\?/)
    fail("Q-encoded header words are not supported")
  out = ""
  f = tmp "/word"
  while (match(h, /=\?[^?]*\?[Bb]\?[A-Za-z0-9+\/=]*\?=/)) {
    out = out rewrite(substr(h, 1, RSTART - 1))
    word = substr(h, RSTART, RLENGTH)
    h = substr(h, RSTART + RLENGTH)
    pre = substr(word, 1, index(substr(word, 3), "?") + 4)
    cs = substr(word, length(pre) + 1, length(word) - length(pre) - 2)
    printf "%s\n", cs > f
    close(f)
    printf "%s", rewrite(capture("openssl base64 -d -A < \"$SCRUB_TMP/word\"")) > f
    close(f)
    out = out pre capture("openssl base64 -A < \"$SCRUB_TMP/word\"") "?="
  }
  system("rm -f \"$SCRUB_TMP/word\"")
  return out rewrite(h)
}

# Decide how to treat the body of a part from its headers.
function classify(ctype, cte,    t, e)
{
  t = tolower(ctype)
  e = tolower(cte)
  if (t ~ /^[ \t]*multipart\//) {
    nb++
    bnd[nb] = param(ctype, "boundary")
    return "text"
  }
  if (e ~ /quoted-printable/)
    fail("quoted-printable is not supported")
  if (e ~ /base64/) {
    if (t ~ /gzip/ || t ~ /\.gz"?/)
      return "gz"
    if (t ~ /zip/)
      return "zip"
    if (t ~ /^[ \t]*text\// || t == "")
      return "b64"
    fail("base64 part of unknown type: " ctype)
  }
  return "text"
}

# Emit the headers collected in hdr[1..nh]; top-level ones are filtered.
function emit_headers(top,    i, name, ctype, cte)
{
  ctype = ""
  cte = ""
  for (i = 1; i <= nh; i++) {
    name = tolower(substr(hdr[i], 1, index(hdr[i], ":") - 1))
    if (top && !(name in keep))
      continue
    if (name == "content-type")
      ctype = substr(hdr[i], index(hdr[i], ":") + 1)
    if (name == "content-transfer-encoding")
      cte = substr(hdr[i], index(hdr[i], ":") + 1)
    printf "%s\n", rewrite_header(hdr[i])
  }
  nh = 0
  return classify(ctype, cte)
}

function flush(    f, z, cmd, l)
{
  if (mode != "gz" && mode != "b64" && mode != "zip") {
    nbody = 0
    return
  }
  f = tmp "/part.b64"
  for (l = 1; l <= nbody; l++)
    print body[l] > f
  close(f)
  if (mode == "zip")
    z = "openssl base64 -d < \"$SCRUB_TMP/part.b64\" |" \
        " sh \"$SCRUB_TOOLS/rezip.sh\" -f '" tui "'"
  else if (mode == "gz")
    z = "openssl base64 -d < \"$SCRUB_TMP/part.b64\" | gzip -dc | " tui
  else
    z = "openssl base64 -d < \"$SCRUB_TMP/part.b64\" | " tui
  if (system(z " > \"$SCRUB_TMP/part.out\"") != 0)
    fail("cannot rewrite " mode " part")
  if (mode == "zip")
    cmd = "openssl base64 -e < \"$SCRUB_TMP/part.out\""
  else {
    if (mode == "gz")
      cmd = "gzip -nc < \"$SCRUB_TMP/part.out\" | openssl base64 -e"
    else
      cmd = "openssl base64 -e < \"$SCRUB_TMP/part.out\""
  }
  while ((cmd | getline l) > 0)
    print l
  close(cmd)
  system("rm -f \"$SCRUB_TMP/part.b64\" \"$SCRUB_TMP/part.out\"")
  nbody = 0
}

function boundary(line,    i)
{
  for (i = 1; i <= nb; i++) {
    if (line == "--" bnd[i] "--")
      return 2
    if (line == "--" bnd[i])
      return 1
  }
  return 0
}

{ sub(/\r$/, "") }

state == "top" || state == "phdr" {
  if ($0 ~ /^[ \t]/ && nh > 0) {
    hdr[nh] = hdr[nh] "\n" $0
    next
  }
  if ($0 != "") {
    hdr[++nh] = $0
    next
  }
  mode = emit_headers(state == "top")
  print ""
  state = "body"
  nbody = 0
  next
}

state == "body" {
  b = boundary($0)
  if (b) {
    flush()
    print
    if (b == 1)
      state = "phdr"
    mode = "text"
    next
  }
  if (mode == "gz" || mode == "b64" || mode == "zip")
    body[++nbody] = $0
  else
    print rewrite($0)
}

END {
  if (failed)
    exit 3
  if (state == "body")
    flush()
}
