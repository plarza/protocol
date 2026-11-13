{
  description = "The aza node, built, and the NixOS module that runs it";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    crane.url = "github:ipetkov/crane/v0.24.0";
    rust-overlay = {
      url = "github:oxalica/rust-overlay";
      inputs.nixpkgs.follows = "nixpkgs";
    };
  };

  outputs =
    {
      self,
      nixpkgs,
      crane,
      rust-overlay,
    }:
    let
      system = "x86_64-linux";
      pkgs = import nixpkgs {
        inherit system;
        overlays = [ rust-overlay.overlays.default ];
      };
      craneLib = (crane.mkLib pkgs).overrideToolchain pkgs.rust-bin.stable."1.99.1".default;
      args = {
        pname = "aza-node";
        version = "0.1.0";
        src = craneLib.cleanCargoSource ./.;
        strictDeps = true;
        doCheck = false;
        cargoExtraArgs = "--locked -p aza-node";
        nativeBuildInputs = [
          pkgs.cmake
          pkgs.perl
          pkgs.rustPlatform.bindgenHook
        ];
        CARGO_BUILD_RUSTFLAGS = "-C target-cpu=x86-64-v3";
      };
      aza-node = craneLib.buildPackage (
        args
        // {
          cargoArtifacts = craneLib.buildDepsOnly args;
          meta.mainProgram = "aza-node";
        }
      );
    in
    {
      packages.${system} = {
        inherit aza-node;
        default = aza-node;
      };

      nixosModules.default =
        { lib, pkgs, ... }:
        {
          imports = [ ./nix/module.nix ];
          services.aza-node.package = lib.mkDefault self.packages.${pkgs.stdenv.hostPlatform.system}.default;
        };
    };
}
