#!/bin/bash
# Build the FAGA-C2T ns-3 simulation against the Ubuntu ns-3 packages (ns-3.41).
#   sudo apt install libns3-dev g++     (Ubuntu 24.04, also under WSL2 on Windows)
set -e
LIBS=$(ls /usr/lib/x86_64-linux-gnu/libns3-*.so | sed 's#.*/lib\(ns3-[^.]*\)\.so#-l\1#' | tr '\n' ' ')
g++ -O2 -std=c++17 -o faga-sim faga-sim.cc $LIBS
echo "built ./faga-sim"
