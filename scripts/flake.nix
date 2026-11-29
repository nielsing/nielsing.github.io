{
  description = "Render social preview cards for niels.ing";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";

  outputs = { nixpkgs, ... }:
    let
      forLinux = nixpkgs.lib.genAttrs [ "x86_64-linux" "aarch64-linux" ];
      renderer = nixpkgs.lib.fileset.toSource {
        root = ./.;
        fileset = nixpkgs.lib.fileset.unions [ ./social_cards.py ./social-card.html ];
      };
    in
    {
      packages = forLinux (system:
        let pkgs = nixpkgs.legacyPackages.${system};
        in {
          default = pkgs.writeShellApplication {
            name = "social-cards";
            runtimeInputs = [ pkgs.python3 pkgs.chromium ];
            inheritPath = false;
            text = ''
              site=.
              if [[ ! -f zola.toml && -f ../zola.toml ]]; then
                site=..
              fi
              exec python3 ${renderer}/social_cards.py --site "$site" "$@"
            '';
          };
        });
    };
}
