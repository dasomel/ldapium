# Removes the bind password from olcSyncrepl lines (sed -E -f, LC_ALL=C).
# slapd stores a `"` inside the password unescaped, so the first `"` is not
# always the end of the value: match up to the key the image writes next, and
# drop the rest of the line where that key does not follow.
s/^(olcSyncrepl::).*/\1 <redacted>/
s/(credentials=").*(" searchbase=)/\1<redacted>\2/
t
s/(credentials=).*/\1<redacted>/
