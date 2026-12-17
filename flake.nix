{
  description = "Development shell for ansible-wazuh-docker";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixpkgs-unstable";
  };

  outputs = { self, nixpkgs }:
    let
      systems = [
        "x86_64-linux"
        "aarch64-linux"
        "aarch64-darwin"
      ];
      forAllSystems = f:
        nixpkgs.lib.genAttrs systems (system: f nixpkgs.legacyPackages.${system});
    in
    {
      devShells = forAllSystems (pkgs: {
        default = pkgs.mkShell {
          packages = [
            pkgs.ansible
            (pkgs.python3.withPackages (ps: [
              ps.pyyaml
              ps.jinja2
            ]))
            pkgs.gitleaks
            pkgs.gnumake
            pkgs.openssl
          ];
        };
      });
    };
}
