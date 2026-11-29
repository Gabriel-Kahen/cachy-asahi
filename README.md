# Cachy-Asahi

An independent project bringing selected CachyOS tools and settings to Asahi Linux on Apple Silicon. The first deliverable is an experimental package overlay for existing Asahi Arch Linux ARM installations. The initial hardware targets are the 13-inch and 15-inch M2 MacBook Air, with Hyprland as the initial desktop environment.

## Try Overlay Preview 1

[Download the prerelease](https://github.com/Gabriel-Kahen/cachy-asahi/releases/tag/overlay-preview-1) · [Verify, install, activate, and remove the overlay](docs/release/overlay-preview-1.md)

The preview ships five packages with matching source and SHA-256 checksums.

| Component | What you get |
| --- | --- |
| Fish and Zsh | Opt-in shell settings, including Fish convenience commands and Zsh completion |
| Setup and First Login | Tools to preview and apply settings as your own user, and deactivate them while preserving your edits |
| Hyprland | An optional template for an existing Hyprland 0.56.x installation, starting at 0.56.2 |

Installing the packages leaves Asahi's boot components, firmware, kernel, graphics, and audio stack in place. You choose which settings to activate.

## Validation status

The preview packages were built on hosted AArch64 runners. The combined shell install, activation, removal, and reinstall passed on a disposable Arch Linux system. Selected package lifecycle checks also passed in emulated AArch64 with 16 KiB pages. Physical validation is still pending on both M2 MacBook Air sizes. The production signed repository, supported fresh installation and boot recovery, and hardware performance measurements remain open. See the [implementation status](docs/implementation-status.md) for the evidence and release gates.

## Roadmap and contributing

The long-term goal is a maintained CachyOS-derived ARM distribution with a signed package repository, measured ARM tuning, Asahi hardware integration, CachyOS tools and desktop settings, and a complete installation, update, and recovery workflow. See the [roadmap](docs/roadmap.md) and [full-port acceptance criteria](docs/acceptance.md).

- Browse the [package candidate inventory](manifests/packages.toml) for source pins, audits, and selection status.
- Follow the [contributing guide](docs/contributing.md) and [contributor instructions](AGENTS.md) for source and evidence requirements.
- Track work or report a problem in [GitHub Issues](https://github.com/Gabriel-Kahen/cachy-asahi/issues). Include your exact Mac model, software and package versions, and whether the result came from physical hardware or a VM.

## License

Original project code and documentation are [MIT licensed](LICENSE). Third-party material retains its own license terms.
