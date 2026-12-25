{
  description = "The aza node, built, and the NixOS module that runs it";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    crane.url = "github:ipetkov/crane/v0.24.0";
    rust-overlay = {
      url = "github:oxalica/rust-overlay";
      inputs.nixpkgs.follows = "nixpkgs";
    };
    forge = {
      url = "git+https://git.aza.network/aza/forge";
      inputs.nixpkgs.follows = "nixpkgs";
      inputs.rust-overlay.follows = "rust-overlay";
    };
  };

  outputs =
    {
      self,
      nixpkgs,
      crane,
      rust-overlay,
      forge,
    }:
    let
      system = "x86_64-linux";
      pkgs = import nixpkgs {
        inherit system;
        overlays = [ rust-overlay.overlays.default forge.overlays.toolchain ];
      };
      # The toolchain rust-toolchain.toml names.
      craneLib = (crane.mkLib pkgs).overrideToolchain (p: p.forgeToolchain (p.rust-bin.fromRustupToolchainFile ./rust-toolchain.toml));
      src = pkgs.lib.cleanSourceWith {
        src = ./.;
        filter = path: type: craneLib.filterCargoSources path type || pkgs.lib.hasSuffix ".bin" path;
        name = "source";
      };
      args = {
        pname = "aza-node";
        version = "0.1.0";
        inherit src;
        strictDeps = true;
        doCheck = false;
        cargoExtraArgs = "--locked -p aza-node";
        CARGO_BUILD_RUSTFLAGS = "-C target-cpu=x86-64-v3";
      };
      aza-node = craneLib.buildPackage (
        args
        // {
          cargoArtifacts = craneLib.buildDepsOnly args;
          meta.mainProgram = "aza-node";
        }
      );
      # The whole workspace, for the checks CI runs before production builds anything: the
      # client library's HTTP stack brings aws-lc-rs, which needs these to build.
      workspace = {
        pname = "aza";
        version = "0.1.0";
        inherit src;
        strictDeps = true;
        # AzaKit (aza-swift) is built for Apple platforms only, by scripts/build-swift.sh and the
        # pre-push hook; uniffi-bindgen does not build from crane's vendored sources.
        cargoExtraArgs = "--locked --workspace --exclude aza-swift";
        # The client library's HTTP client loads the system's CA certificates; the sandbox has none.
        SSL_CERT_FILE = "${pkgs.cacert}/etc/ssl/certs/ca-bundle.crt";
        nativeBuildInputs = [
          pkgs.cmake
          pkgs.perl
          pkgs.rustPlatform.bindgenHook
        ];
      };
      workspaceArtifacts = craneLib.buildDepsOnly workspace;
    in
    {
      packages.${system} = {
        inherit aza-node;
        default = aza-node;
      };

      # What nixbot builds on every push (ci.aza.network): the node production runs, which the
      # homelab pins once it has built, and the workspace's format, lints and tests.
      checks.${system} = {
        inherit aza-node;
        fmt = craneLib.cargoFmt { inherit src; };
        clippy = craneLib.cargoClippy (
          workspace
          // {
            cargoArtifacts = workspaceArtifacts;
            cargoClippyExtraArgs = "--all-targets -- -D warnings";
          }
        );
        tests = craneLib.cargoTest (workspace // { cargoArtifacts = workspaceArtifacts; });
      };

      nixosModules.default =
        { lib, pkgs, ... }:
        {
          imports = [ ./nix/module.nix ];
          services.aza-node.package = lib.mkDefault self.packages.${pkgs.stdenv.hostPlatform.system}.default;
        };
    };
}
