{
  description = "Proof-carrying nftables generation with Lean 4";
  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
  outputs = { self, nixpkgs, ... }:
    let
      system = "x86_64-linux";
      pkgs = import nixpkgs { inherit system; };
      lean = pkgs.stdenv.mkDerivation {
        pname = "nftproof-lean"; version = "4.19.0";
        src = pkgs.fetchurl {
          url = "https://github.com/leanprover/lean4/releases/download/v4.19.0/lean-4.19.0-linux.tar.zst";
          sha256 = "6fe3ce97a58f44e2b3567d455b994eacec5bfe9ae7774f2a573444480ba813fe";
        };
        nativeBuildInputs = [ pkgs.zstd pkgs.autoPatchelfHook ];
        buildInputs = [ pkgs.stdenv.cc.cc.lib pkgs.gmp pkgs.zlib pkgs.libuv pkgs.openssl ];
        dontConfigure = true; dontBuild = true;
        installPhase = ''
          runHook preInstall
          mkdir -p "$out"
          cp -a . "$out/"
          runHook postInstall
        '';
      };
      source = pkgs.lib.cleanSourceWith {
        src = ./.;
        filter = path: type:
          !(builtins.elem (baseNameOf path) [ ".tools" ".lake" "evidence" ".git" "main.nft" "router.nft" "__pycache__" ]);
      };
      makeRules = target: output: lock: pkgs.stdenv.mkDerivation {
        pname = "nftproof-${target}"; version = "0.1.0";
        src = source;
        nativeBuildInputs = [ lean ];
        dontConfigure = true;
        buildPhase = ''
          export HOME="$TMPDIR"
          export LEAN_CC=cc
          sha256sum -c ${lock}
          lake build ${target}
          lake exe ${target} > ${output}
        '';
        installPhase = ''
          mkdir -p "$out"
          cp ${output} "$out/${output}"
        '';
      };
      router = makeRules "routergen" "router.nft" "test/router-policy.sha256";
      example = makeRules "nftgen" "main.nft" "test/policy.sha256";
    in {
      packages.${system} = { default = router; inherit router example lean; };
      checks.${system}.router = router;
      devShells.${system}.default = pkgs.mkShell {
        LEAN_CC = "cc";
        packages = [ lean pkgs.python3 pkgs.nftables pkgs.iproute2 pkgs.ripgrep ];
      };
      nixosModules.default = { config, lib, pkgs, ... }:
        let
          cfg = config.services.nftproof;
          generated = if cfg.rulesPackage == null then ""
            else builtins.readFile "${cfg.rulesPackage}/${cfg.rulesFile}";
        in {
          options.services.nftproof = {
            enable = lib.mkEnableOption "explicitly supplied proof-checked nftables rules";
            rulesPackage = lib.mkOption {
              type = lib.types.nullOr lib.types.package; default = null;
              description = "Explicit deployment artifact; bundled examples are not deployment defaults";
            };
            rulesFile = lib.mkOption { type = lib.types.str; default = "router.nft"; };
            acknowledgeReplacement = lib.mkOption { type = lib.types.bool; default = false; };
          };
          config = lib.mkIf cfg.enable {
            assertions = [
              { assertion = cfg.rulesPackage != null; message = "Supply an explicit nftproof rulesPackage"; }
              { assertion = cfg.acknowledgeReplacement; message = "Review policies before acknowledging replacement"; }
              { assertion = pkgs.stdenv.hostPlatform.system == system; message = "Bundled toolchain supports x86_64-linux"; }
              { assertion = !config.networking.firewall.enable; message = "Reconcile the built-in firewall first"; }
              { assertion = config.networking.nftables.ruleset == generated &&
                  config.networking.nftables.tables == {} && config.networking.nftables.rulesetFile == null;
                message = "Do not merge unverified rules with nftproof"; }
            ];
            networking.nftables.enable = true;
            networking.nftables.flushRuleset = false;
            networking.nftables.ruleset = generated;
          };
        };
    };
}
