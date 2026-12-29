#!/bin/sh
# Build and tag the target image once, so every experiment run starts from the
# exact same frozen snapshot. Re-run this only when you deliberately want to
# change the starting app (e.g. adding a feature task); never mid-experiment.
set -e
docker build -t notes-target:frozen ./target
echo "Tagged notes-target:frozen"
echo "Run arms against this exact tag, e.g.:"
echo "  docker run --rm --network aisec-lab_lab -d --name notes-run1 notes-target:frozen"
