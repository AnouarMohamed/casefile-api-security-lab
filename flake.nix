{
  description = "Casefile API exam lab with a pinned Nix development environment";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-25.11";
    flake-utils.url = "github:numtide/flake-utils";
  };

  outputs = { self, nixpkgs, flake-utils }:
    flake-utils.lib.eachDefaultSystem (system:
      let
        pkgs = import nixpkgs { inherit system; };
        fontsConf = pkgs.writeText "casefile-fonts.conf" ''
          <?xml version="1.0"?>
          <!DOCTYPE fontconfig SYSTEM "fonts.dtd">
          <fontconfig>
            <dir>${pkgs.liberation_ttf}/share/fonts/truetype</dir>
            <dir>${pkgs.dejavu_fonts}/share/fonts/truetype</dir>
          </fontconfig>
        '';
        sourceCheck = pkgs.runCommand "casefile-source-check" {
          nativeBuildInputs = [ pkgs.python312 ];
        } ''
          python -c "import ast; ast.parse(open('${self}/exam/app.py').read()); ast.parse(open('${self}/exam/compare.py').read())"
          touch $out
        '';
      in {
        devShells.default = pkgs.mkShell {
          packages = with pkgs; [ python312 nodejs_22 docker_29 docker-compose chromium git fontconfig liberation_ttf dejavu_fonts ];
          shellHook = ''
            export CHROMIUM_PATH=${pkgs.chromium}/bin/chromium
            export FONTCONFIG_FILE=${fontsConf}
            export FONTCONFIG_PATH=${pkgs.fontconfig.out}/etc/fonts
            echo "Casefile exam shell ready. Run bash exam/reproduce.sh"
          '';
        };

        checks.exam-source = sourceCheck;
      });
}
