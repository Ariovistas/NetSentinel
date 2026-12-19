#!/usr/bin/env sh
# End-to-end demo in a throwaway workspace: scope policy, enrollment, synthetic office scenario, import and replay,
# coverage, Isolation Forest training and promotion, detections, evaluation against labels, casework, backup.
# Synthetic data only: nothing here reads a network interface.
set -eu
HOME_DIR="${1:-.netsentinel-demo}"
rm -rf "$HOME_DIR"
netsentinel --home "$HOME_DIR" demo
echo
echo "Start the console with:  netsentinel --home $HOME_DIR serve"
