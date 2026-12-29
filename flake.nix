{
  description = "Tools that check band: Lean, fuzzing, mutation testing";

  # A revision whose Lean is in the binary cache for macOS. Later ones have
  # to compile it.
  inputs.nixpkgs.url = "github:NixOS/nixpkgs/23bf3288d87fd6d46b0f2ef6e7050b770839f5d6";

  outputs =
    { nixpkgs, ... }:
    let
      systems = [
        "aarch64-darwin"
        "aarch64-linux"
        "x86_64-linux"
      ];
      forAll = nixpkgs.lib.genAttrs systems;
    in
    {
      # Rust itself comes from rustup, which Kani and cargo-fuzz both need.
      devShells = forAll (
        system:
        let
          pkgs = nixpkgs.legacyPackages.${system};
        in
        {
          default = pkgs.mkShellNoCC {
            packages = [
              pkgs.cargo-deny
              pkgs.cargo-fuzz
              pkgs.cargo-mutants
              pkgs.lean4
              pkgs.shellcheck
            ];
          };
        }
      );
    };
}
