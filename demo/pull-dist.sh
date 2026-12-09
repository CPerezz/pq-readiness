#!/bin/sh
# Copies the Rabby build (without source maps) from the build box to .work/rabby-dist.
set -e
dest="$(dirname "$0")/../.work/rabby-dist"
rm -rf "$dest.new" && mkdir -p "$dest.new"
ssh -o BatchMode=yes -o ConnectTimeout=10 -o ServerAliveInterval=10 dappnode 'cd ~/pq-readiness/Rabby/dist && tar czf - --exclude="*.map" .' | tar xzf - -C "$dest.new"
# A changed sw.js makes Chrome install the worker again; otherwise it keeps the background scripts it imported.
echo "// build $(date +%s)" >> "$dest.new/sw.js"
rm -rf "$dest" && mv "$dest.new" "$dest"
echo "dist updated: $(du -sh "$dest" | cut -f1)"
