{
  description = "tc8-harness: the build environment every lane runs in, from one declaration";

  inputs = {
    # The vsomeip submodule is part of what the environment builds.
    self.submodules = true;
    # The toolchain: compilers, CMake, Java, Rust, libpcap, libtins and the rest.
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-26.11";
  };

  outputs = { self, nixpkgs }:
    let
      system = "x86_64-linux";
      pkgs = nixpkgs.legacyPackages.${system};
      tc8 = import ./nix/tc8.nix { inherit pkgs; tree = self; };
    in
    {
      packages.${system} = tc8.packages // { default = tc8.packages.env; };
      devShells.${system}.default = tc8.shell;
    };
}
