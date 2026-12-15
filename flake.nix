{
  description = "credlock: hand secrets to one command at a time, after you've seen what is asked for and why";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixpkgs-unstable";
  };

  outputs = { self, nixpkgs }:
    let
      # No Intel Macs (x86_64-darwin): nixpkgs-unstable dropped them before
      # this flake's first lock, so their outputs only ever threw.
      systems = [ "x86_64-linux" "aarch64-linux" "aarch64-darwin" ];
      forAllSystems = nixpkgs.lib.genAttrs systems;
    in
    {
      packages = forAllSystems (system:
        let
          pkgs = nixpkgs.legacyPackages.${system};
          # The last release, from VERSION, plus the commit it was built from:
          # a build of main between releases is "0.1.0+6d36c09", not "0.1.0".
          release = pkgs.lib.removeSuffix "\n" (builtins.readFile ./VERSION);
          version = "${release}+${self.shortRev or self.dirtyShortRev or "unknown"}";
          linux = pkgs.stdenv.hostPlatform.isLinux;
          darwin = pkgs.stdenv.hostPlatform.isDarwin;
          # Go 1.26 by name, not nixpkgs' default go, which has moved on to
          # 1.27: CI tests the 1.26 line, so the build should be what it tested.
          # Move both, here and in the dev shell, when Go 1.28 ships.
          credlock = { window }: pkgs.buildGo126Module {
            pname = "credlock";
            inherit version;
            src = self;
            vendorHash = "sha256-Ssq9zE5Zs620sVXvZ/t3aXBtBVCso8qfxbGxsEIPXMU=";
            # The 1Password SDK's desktop-app sign-in needs cgo: it loads the
            # app's library at run time, on Linux as on a Mac.
            env.CGO_ENABLED = 1;
            # On Linux the approval window is GTK 4 and libadwaita, behind the
            # gtk build tag. Without it credlock only asks a hub.
            tags = pkgs.lib.optional (linux && window) "gtk";
            nativeBuildInputs = pkgs.lib.optional (linux && window) pkgs.pkg-config
              ++ pkgs.lib.optional darwin pkgs.rcodesign;
            buildInputs = pkgs.lib.optionals (linux && window) [ pkgs.gtk4 pkgs.libadwaita ];
            ldflags = [ "-s" "-w" "-X main.version=${version}" ];
            # On a Mac, sign with the hardened runtime. Without it macOS loads
            # whatever DYLD_INSERT_LIBRARIES names into credlock, and lets a
            # debugger attach. It keeps code out of this build's processes, not
            # a program running as you away from secrets: that can stand in
            # for credlock instead (README, Limits). Library validation stays
            # off (the entitlement), because the resolver loads 1Password's
            # library, which AgileBits signs, and this build links libresolv
            # from the Nix store. Apple's codesign isn't in the sandbox, and
            # sigtool can't set the runtime flag, so rcodesign signs it, ad hoc
            # as before. Nothing re-signs the binary after this step, and
            # scripts/check-hardened.sh, which CI runs, fails if anything does.
            postFixup = pkgs.lib.optionalString darwin ''
              rcodesign sign --code-signature-flags runtime \
                --entitlements-xml-file ${./cmd/credlock/credlock.entitlements} \
                $out/bin/credlock
            '';
            meta = {
              description = "Hand secrets to one command at a time, after you've seen what is asked for and why";
              homepage = "https://github.com/cdmckay/credlock";
              license = pkgs.lib.licenses.gpl3Plus;
              mainProgram = "credlock";
              platforms = pkgs.lib.platforms.darwin ++ pkgs.lib.platforms.linux;
            };
          };
        in
        {
          default = credlock { window = true; };
          # For machines that only ask a hub, such as servers: no window, so
          # no GTK. On a Mac it is the same as default.
          headless = credlock { window = false; };
        });

      devShells = forAllSystems (system:
        let
          pkgs = nixpkgs.legacyPackages.${system};
        in
        {
          default = pkgs.mkShell {
            packages = [
              # The same Go as the package, above.
              pkgs.go_1_26
              pkgs.gopls
              pkgs.golangci-lint
            ] ++ pkgs.lib.optionals pkgs.stdenv.hostPlatform.isLinux [
              # The approval window's build: go build -tags gtk.
              pkgs.pkg-config
              pkgs.gtk4
              pkgs.libadwaita
            ];
          };
        });
    };
}
