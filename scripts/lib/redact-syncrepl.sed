# Removes the bind password from olcSyncrepl lines (sed -E -f, LC_ALL=C).
# Input must be unfolded (ldapsearch -o ldif-wrap=no).
# slapd stores a `"` inside the password unescaped, so the first `"` is not
# always the end of the value: match up to the key the image writes next, and
# drop the rest of the line where that key does not follow. A `"` in the removed
# part is said, because it can also be a setting inserted behind the password.
s/^(olcSyncrepl::).*/\1 <redacted>/
/credentials="<redacted, holds a double quote>" searchbase=/b
s/(credentials=").*".*(" searchbase=)/\1<redacted, holds a double quote>\2/
t
s/(credentials=").*(" searchbase=)/\1<redacted>\2/
t
s/(credentials=).*/\1<redacted>/
