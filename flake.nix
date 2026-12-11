{
  description = "bend-webpush: Web Push in Bend (web-push's Web.WebPush): the payload encrypted (aesgcm), VAPID's JWT, the request";

  inputs = {
    # the pinned Bend (2.0.39, with BendTT for --verdict), as mugen-app's
    bend-frp.url = "github:hhefesto/bend-frp";
    nixpkgs.follows = "bend-frp/nixpkgs";
    bend-crypto = { url = "github:hhefesto/bend-crypto"; inputs.bend-frp.follows = "bend-frp"; };
    bend-sha2 = { url = "github:hhefesto/bend-sha2"; inputs.bend-frp.follows = "bend-frp"; };
    bend-radix = { url = "github:hhefesto/bend-radix"; inputs.bend-frp.follows = "bend-frp"; };
    bend-wire = { url = "github:hhefesto/bend-wire"; inputs.bend-frp.follows = "bend-frp"; };
    bend-json = { url = "github:hhefesto/bend-json"; inputs.bend-frp.follows = "bend-frp"; };
    # AES-128-GCM (constant-time, bitsliced; proved equal to SP 800-38D),
    # Giulio Rebuffo's, MIT: pinned to the commit checked on Bend 2.0.39
    bend-collections = { url = "github:Giulio2002/bend-collections/4a2821dbcaeb8b57f6a6c61e18483750aedae07d"; flake = false; };
  };

  outputs = inputs@{ self, nixpkgs, bend-frp, ... }:
    let
      system = "x86_64-linux";
      pkgs = nixpkgs.legacyPackages.${system};
      lib = pkgs.lib;
      bend = bend-frp.packages.${system}.bend;
      # the libraries this one imports (../bend-NAME/), put beside it
      deps = [ "crypto" "sha2" "radix" "wire" "json" "collections" ];
      modules = [ "WebPush" ];
      # probe/NAME.bend: each prints a line per check, "ok" or "FAIL"
      probes = [ "WebPush" ];
      # run `script` in a writable copy of the source, its libraries beside it
      inSource = name: tools: script:
        pkgs.runCommand "bend-webpush-${name}" { nativeBuildInputs = [ bend ] ++ tools; } ''
          export HOME=$TMPDIR BEND_NO_TELEMETRY=1
          mkdir w
          cp -r ${self} w/bend-webpush
          ${lib.concatMapStrings (x: "cp -r ${inputs."bend-${x}"} w/bend-${x}\n") deps}
          chmod -R u+w w
          cd w/bend-webpush
          ${script}
          touch $out
        '';
    in {
      # the source, to put beside a Bend program as bend-webpush/
      packages.${system}.default = pkgs.runCommand "bend-webpush" { } ''
        cp -r ${self} $out
        chmod u+w $out
        rm -f $out/flake.nix $out/flake.lock
      '';

      checks.${system} = {
        modules = inSource "modules" [ ] (lib.concatMapStrings (m: ''
          echo "== ${m}"
          bend ${m}.bend --check-only 2>&1 | tee m.log
          grep -q 'ALL PROOFS CHECK' m.log
        '') modules);
        # against web-push itself (its webPushEncrypt), RFC 8291, crypton
        probes = inSource "probes" [ ] (lib.concatMapStrings (p: ''
          echo "== probe/${p}"
          (cd probe && bend ${p}.bend) 2>&1 | tee p.log
          grep -q '^ok ' p.log
          ! grep -q -e '^FAIL' -e 'PROOFS FAIL' -e '^Error' p.log
        '') probes);
      };
    };
}
