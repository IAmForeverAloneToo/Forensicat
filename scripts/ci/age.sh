#!/usr/bin/env bash
# Install age (https://github.com/FiloSottile/age), the tool a collection made with
# --encrypt-to is opened with. Test-only, pinned by version and SHA-256. Ubuntu's own package
# is too old for the post-quantum keys. Its files go to the folder given, or /usr/local/bin.
set -euo pipefail
V=v1.4.0
case "$(uname -s)-$(uname -m)" in
  Linux-x86_64)  f=age-$V-linux-amd64.tar.gz sum=63d2f666efd5456eff86c956449ecb322f2b6eb6c5a5af4714ebb318650867cd ;;
  Linux-aarch64) f=age-$V-linux-arm64.tar.gz sum=2d6f8a8c3eb30f365103993601a71fce71e57eeccf6a4c43c42192f899eab436 ;;
  MINGW*-x86_64) f=age-$V-windows-amd64.zip sum=127128b0b996b289f83515cf623665c720260cbfbb3546fbf5954e5f50b7b45f ;;
  *) echo "no age for $(uname -a)" >&2; exit 1 ;;
esac
to="${1:-/usr/local/bin}"
d="$(mktemp -d)"
curl -sSfL --retry 5 --retry-all-errors --max-time 120 -o "$d/$f" \
  "https://github.com/FiloSottile/age/releases/download/$V/$f"
echo "$sum  $d/$f" | sha256sum -c -
case "$f" in
  *.zip) python -I -m zipfile -e "$(cygpath -w "$d/$f")" "$(cygpath -w "$d")"; mkdir -p "$to"; cp "$d"/age/age*.exe "$to" ;;
  *) tar -xzf "$d/$f" -C "$d"; sudo install -t "$to" "$d/age/age" "$d/age/age-keygen" ;;
esac
rm -r "$d"
"$to/age" --version
