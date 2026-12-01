#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Exercise only the explicitly selected disposable user's shell files.
set -euo pipefail
umask 077
export PATH=/usr/bin:/bin

if [[ $# != 2 || $1 != exercise && $1 != verify ]]; then
    printf 'Usage: %s exercise|verify DISPOSABLE_USER\n' "${0##*/}" >&2
    exit 2
fi
if [[ $(id -u) == 0 || $(id -un) != "$2" || ${HOME:-} != /* ||
      ! -d $HOME || ! -O $HOME || -L $HOME ]]; then
    printf 'Run from the selected disposable user’s own ordinary Bash session.\n' >&2
    exit 2
fi
unset XDG_CONFIG_HOME XDG_STATE_HOME XDG_CACHE_HOME XDG_DATA_HOME ZDOTDIR
fish_config="$HOME/.config/fish/config.fish"
zsh_config="$HOME/.zshrc"
if [[ -L $HOME/.config || -L $HOME/.config/fish || -L $fish_config || -L $zsh_config ]]; then
    printf 'Refusing linked shell configuration paths.\n' >&2
    exit 2
fi

if [[ $1 == exercise ]]; then
    if [[ -e $fish_config || -e $zsh_config ]]; then
        printf 'The disposable account must start with unused Fish and Zsh paths.\n' >&2
        exit 2
    fi
    mkdir -p -- "$HOME/.config/fish"
    (set -C
     printf '%s\n' '# original Fish trial setting' > "$fish_config"
     printf '%s\n' '# original Zsh trial setting' > "$zsh_config")
    cachy-asahi-first-login inspect
    cachy-asahi-first-login activate --components fish zsh
    printf '%s\n' '# original Fish trial setting' | cmp - "$fish_config"
    printf '%s\n' '# original Zsh trial setting' | cmp - "$zsh_config"
    cachy-asahi-first-login activate --components fish zsh --apply
    fish -ic 'type -q caa_mcd; and type -q caa_ll'
    zsh -ic '[[ ${_CACHY_ASAHI_ZSH_LOADED-} == 1 ]] && (( $+functions[compdef] ))'
    printf '%s\n' '# later Fish trial edit' >> "$fish_config"
    printf '%s\n' '# later Zsh trial edit' >> "$zsh_config"
    cachy-asahi-setup remove --components fish zsh
    cachy-asahi-setup remove --components fish zsh --apply
fi

printf '%s\n' '# original Fish trial setting' '# later Fish trial edit' | cmp - "$fish_config"
printf '%s\n' '# original Zsh trial setting' '# later Zsh trial edit' | cmp - "$zsh_config"
fish -ic 'not type -q caa_mcd; and not type -q caa_ll'
zsh -ic '[[ -z ${_CACHY_ASAHI_ZSH_LOADED-} ]]'
printf 'Shell %s checks passed.\n' "$1"
