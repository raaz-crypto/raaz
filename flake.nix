{

  description = "Development environment for raaz, a fast and type safe cryptographic library in haskell";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    flake-utils.url = "github:numtide/flake-utils";
  };

  outputs = { self, nixpkgs, flake-utils }:
    flake-utils.lib.eachDefaultSystem (system:
      let pkgs = nixpkgs.legacyPackages.${system};
          compiler = pkgs.haskell.compiler.ghcHEAD;
          cabal    = pkgs.haskellPackages.cabal-install;
       in
        {
          devShell = pkgs.mkShell {
            buildInputs = [ pkgs.editorconfig-checker
                            pkgs.zlib
                            compiler
                            cabal
                          ];
          };
        }
    );
}
