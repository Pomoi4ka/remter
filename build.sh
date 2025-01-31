#!/bin/sh

set -xe

cc=cc
$cc -Wall -Wextra -pedantic -std=c89 -pipe -ggdb main.c -o main -lcrypto
