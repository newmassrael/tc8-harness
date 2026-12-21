# Every piece of the tc8-harness build environment, built from what this repository
# declares: the toolchain from nixpkgs (pinned by flake.lock), the SOME/IP stack from
# third_party/someip-stack.json, the SCE generator and googletest from nix/sources.json.
# flake.nix only exposes them.
#
# `tree` is the repository as a path, not the flake's `self`: a path's pieces enter the
# store by their own content, so a derivation built from one directory changes only when
# that directory does, and the image's recipe (its store path) changes only when what it
# is built from does. `self` would put the whole tree in every derivation's inputs, and
# every commit would name a new environment.
{ pkgs, tree }:
let
  inherit (pkgs) lib stdenv;

  decl = builtins.fromJSON (builtins.readFile (tree + "/third_party/someip-stack.json"));
  sources = builtins.fromJSON (builtins.readFile ./sources.json);

  # Two pins are recorded twice, each for a reader that cannot read the other's file,
  # and evaluation stops when a pair disagrees. The SCE revision: third_party/sce/VERSION
  # (written by the vendoring step, read by the CMake pin check) and sources.json (the
  # full commit and content hash a fetch needs). The googletest tag: the FetchContent
  # declaration in unit_tests/CMakeLists.txt and sources.json (the commit it names).
  sceVersion = lib.removeSuffix "\n" (builtins.readFile (tree + "/third_party/sce/VERSION"));
  unitTestLines = lib.splitString "\n" (builtins.readFile (tree + "/unit_tests/CMakeLists.txt"));
  gtestTags = lib.concatMap
    (line: let m = builtins.match "[[:space:]]*GIT_TAG[[:space:]]+([^[:space:]]+)[[:space:]]*" line;
           in if m == null then [ ] else m)
    unitTestLines;
  pinsAgree =
    lib.assertMsg (lib.hasPrefix sceVersion sources.sce.rev)
      "nix/sources.json sce.rev ${sources.sce.rev} is not the revision third_party/sce/VERSION names (${sceVersion})"
    && lib.assertMsg (gtestTags == [ sources.googletest.tag ])
      "nix/sources.json googletest.tag ${sources.googletest.tag} is not the GIT_TAG unit_tests/CMakeLists.txt declares (${toString gtestTags})";

  # A quilt series applied in order: one patch a line, quilt's options after its name,
  # -p1 by default as quilt does.
  applySeries = dir: ''
    while IFS= read -r line || [ -n "$line" ]; do
      line="''${line%%#*}"
      set -- $line
      [ $# -gt 0 ] || continue
      name="$1"; shift
      [ $# -gt 0 ] || set -- -p1
      echo "applying $name"
      patch "$@" < "${dir}/$name"
    done < "${dir}/series"
  '';

  boost = stdenv.mkDerivation {
    pname = "boost";
    inherit (decl.boost) version;
    src = pkgs.fetchurl { inherit (decl.boost) url sha256; };
    nativeBuildInputs = [ pkgs.which ];
    configurePhase = ''
      runHook preConfigure
      ./bootstrap.sh --prefix=$out --with-libraries=${lib.concatStringsSep "," decl.boost.libraries}
      runHook postConfigure
    '';
    buildPhase = ''
      runHook preBuild
      ./b2 -j$NIX_BUILD_CORES -d0 variant=release link=shared threading=multi install
      runHook postBuild
    '';
    dontInstall = true;
    meta.license = lib.licenses.boost;
  };

  vsomeip = stdenv.mkDerivation {
    pname = "vsomeip";
    version = "submodule";
    src = builtins.path { path = tree + "/third_party/vsomeip"; name = "vsomeip-source"; };
    nativeBuildInputs = [ pkgs.cmake ];
    buildInputs = [ boost ];
    postPatch = applySeries (tree + "/patches/vsomeip");
    cmakeBuildType = "RelWithDebInfo";
    # libvsomeip3 dlopen()s its configuration plugin (libvsomeip3-cfg.so) and the
    # other plugins by file name, which the loader resolves against libvsomeip3's own
    # RUNPATH. Nothing links them, so the fixup's RUNPATH shrinking drops $out/lib, and
    # every application then starts without its configuration ("Configuration module
    # could not be loaded!"). Put it back once the fixup is done.
    postFixup = ''
      for lib in $out/lib/libvsomeip3*.so.*.*.*; do
        patchelf --add-rpath $out/lib "$lib"
      done
    '';
    meta.license = lib.licenses.mpl20;
  };

  commonapiRuntime = component: deps: stdenv.mkDerivation {
    pname = builtins.replaceStrings [ "_" ] [ "-" ] component;
    inherit (decl.${component}) version;
    src = builtins.fetchGit {
      url = decl.${component}.git;
      rev = decl.${component}.commit;
      shallow = true;
    };
    nativeBuildInputs = [ pkgs.cmake ];
    buildInputs = deps;
    postPatch = lib.optionalString (decl.${component} ? patches)
      (applySeries (tree + "/${decl.${component}.patches}"));
    # Both declare cmake_minimum_required(2.8.12), which CMake 4 refuses; and
    # CommonAPI's export(PACKAGE) would otherwise write a user package registry entry.
    cmakeFlags = [
      "-DCMAKE_POLICY_VERSION_MINIMUM=3.5"
      "-DCMAKE_EXPORT_NO_PACKAGE_REGISTRY=ON"
      "-DCMAKE_FIND_USE_PACKAGE_REGISTRY=OFF"
    ];
    meta.license = lib.licenses.mpl20;
  };
  commonapi-core-runtime = commonapiRuntime "commonapi_core_runtime" [ ];
  commonapi-someip-runtime =
    commonapiRuntime "commonapi_someip_runtime" [ commonapi-core-runtime vsomeip boost ];

  # The CommonAPI code generators are Eclipse applications. They run here on the Java
  # runtime this environment pins, through the archive's own Equinox launcher jar, not
  # through the native launcher binaries the archive also carries (built for some other
  # system's loader). Each run gets its own Eclipse workspace and configuration area, so
  # nothing is written outside the run (see nix/generator-wrapper.sh).
  generator = component: program: stdenv.mkDerivation {
    pname = program;
    inherit (decl.${component}) version;
    src = pkgs.fetchurl { inherit (decl.${component}) url sha256; };
    nativeBuildInputs = [ pkgs.unzip ];
    dontUnpack = true;
    dontConfigure = true;
    dontBuild = true;
    installPhase = ''
      runHook preInstall
      share=$out/share/${program}
      mkdir -p $share $out/bin
      unzip -q $src -d $share
      rm -rf $share/${program}-linux-* $share/${program}-windows-* $share/${program}.app
      launcher=$(echo $share/plugins/org.eclipse.equinox.launcher_*.jar)
      [ -f "$launcher" ] || { echo "no Equinox launcher jar in the archive" >&2; exit 1; }
      substitute ${./generator-wrapper.sh} $out/bin/${program} \
        --subst-var-by shell ${pkgs.runtimeShell} \
        --subst-var-by coreutils ${pkgs.coreutils} \
        --subst-var-by java ${pkgs.jre_headless} \
        --subst-var-by install $share \
        --subst-var-by launcher "$launcher" \
        --subst-var-by program ${program} \
        --subst-var-by version ${decl.${component}.version}
      chmod +x $out/bin/${program}
      runHook postInstall
    '';
    meta.license = lib.licenses.epl20;
    # The archive carries compiled Eclipse plugins; their source is the release tag of
    # the repository the archive is published from.
    meta.homepage = builtins.head (lib.splitString "/releases/" decl.${component}.url);
  };
  commonapi-core-generator = generator "commonapi_core_generator" "commonapi-core-generator";
  commonapi-someip-generator = generator "commonapi_someip_generator" "commonapi-someip-generator";

  # The SCE generator. Its build script stamps the commit it is built from into the
  # binary by asking git (`git rev-parse --short=12 HEAD`), and the CMake pin check
  # compares that stamp with third_party/sce/VERSION; without a repository the stamp
  # reads "unknown" and the check can only report that it could not run. The source is
  # fetched without its .git, whose bytes differ from one fetch to the next (2026-12-21:
  # a second build machine got another hash for the same commit), and the build gives
  # it a repository whose detached HEAD is the pinned commit. That is the stamp's whole
  # input, and the hash above fixes the content that commit holds.
  sceSrc = pkgs.fetchgit {
    inherit (sources.sce) url rev hash;
  };
  sce-codegen = pkgs.rustPlatform.buildRustPackage {
    pname = "sce-codegen";
    version = sceVersion;
    src = sceSrc;
    # The vendored crates, named by content: the lock file is read at build time, not at
    # evaluation time, so evaluating this file builds nothing.
    inherit (sources.sce) cargoHash;
    buildAndTestSubdir = "sce-build";
    cargoBuildFlags = [ "--bin" "sce-codegen" ];
    buildFeatures = [ "cli" ];
    # bindgenHook: the libxml crate generates its bindings with bindgen at build time.
    nativeBuildInputs = [ pkgs.pkg-config pkgs.git pkgs.makeWrapper pkgs.rustPlatform.bindgenHook ];
    # preBuild, not postUnpack: buildRustPackage hands its unpack hooks to the vendoring
    # derivation too, which has no git and needs no stamp.
    preBuild = ''
      git init -q .
      echo ${sources.sce.rev} > .git/HEAD
    '';
    buildInputs = [ pkgs.libxml2 ];
    doCheck = false;
    # nixpkgs wraps the build in cargo-auditable, whose cargo-metadata call passes the
    # requested features through again and fails on a feature that only enables an
    # optional `dep:` dependency (sce-specs's `clap`). The audit section it would
    # embed is a dependency list Cargo.lock in the source already records.
    auditable = false;
    # It formats what it generates with clang-format of major 19 and refuses any other.
    postInstall = ''
      wrapProgram $out/bin/sce-codegen --prefix PATH : ${pkgs.llvmPackages_19.clang-tools}/bin
    '';
    # Dual licensed by its copyright holder; this environment conveys it under the
    # first option, AGPL-3.0-only with the SCE Linking Exception (see `notices`).
    meta.license = lib.licenses.agpl3Only;
    meta.homepage = lib.removeSuffix ".git" sources.sce.url;
  };

  # GoogleTest at the tag unit_tests/CMakeLists.txt declares, installed with its CMake
  # package files so that file's FetchContent takes it instead of cloning.
  googletest = stdenv.mkDerivation {
    pname = "googletest";
    version = lib.removePrefix "v" sources.googletest.tag;
    src = builtins.fetchGit {
      inherit (sources.googletest) url rev;
      shallow = true;
    };
    nativeBuildInputs = [ pkgs.cmake ];
    # nixpkgs's CMake hook passes absolute install directories; GoogleTest's package
    # file appends its include directory to the package prefix, so an absolute one
    # names <prefix>/<prefix>/include. Relative directories are what it expects.
    cmakeFlags = [ "-DCMAKE_INSTALL_INCLUDEDIR=include" "-DCMAKE_INSTALL_LIBDIR=lib" ];
    meta.license = lib.licenses.bsd3;
    meta.homepage = lib.removeSuffix ".git" sources.googletest.url;
  };

  # What a build, a test run and the on-wire suites need. The orchestrator's netns
  # topology drives iproute2, sysctl, ethtool, ping, unshare and mount; the ssh-remote
  # fixture ssh and sshd; the harness iptables, for the tester-side suppression chain
  # (tester_stimulus_chain.h).
  tools = with pkgs; [
    stdenv.cc stdenv.cc.bintools cmake gnumake ninja pkg-config ccache
    python3 git openssh cacert jq
    coreutils-full bashInteractive findutils gnugrep gnused gawk which diffutils
    gnupatch quilt gzip gnutar xz unzip curl file
    libpcap libtins
    cargo rustc
    iproute2 procps ethtool iputils util-linux libcap tcpdump iptables
  ];

  repository = "https://github.com/newmassrael/tc8-harness";

  # What this repository builds into the environment, each with the source it is built
  # from: the rows of the notices' table that the toolchain's own metadata cannot give.
  components =
    let
      gitSource = d: "${d.git} at ${d.commit}"
        + lib.optionalString (d ? patches) ", with the series in ${d.patches}";
      archive = d: drv: "${drv.meta.homepage} at tag ${d.version} (the image holds its release archive, ${d.url})";
    in
    [
      { drv = boost; source = decl.boost.url; }
      { drv = vsomeip; source = "third_party/vsomeip of this repository (a submodule), with the series in patches/vsomeip"; }
      { drv = commonapi-core-runtime; source = gitSource decl.commonapi_core_runtime; }
      { drv = commonapi-someip-runtime; source = gitSource decl.commonapi_someip_runtime; }
      { drv = commonapi-core-generator; source = archive decl.commonapi_core_generator commonapi-core-generator; }
      { drv = commonapi-someip-generator; source = archive decl.commonapi_someip_generator commonapi-someip-generator; }
      { drv = sce-codegen; source = "${sources.sce.url} at ${sources.sce.rev}"; }
      { drv = googletest; source = "${sources.googletest.url} at ${sources.googletest.tag} (${sources.googletest.rev})"; }
    ];

  licenseText = p:
    let
      # nixpkgs writes a license as a name, a license set, or a compound set whose
      # members are joined by its operator (AND, OR); a compound inside another is
      # parenthesised, as in an SPDX expression.
      expr = nested: l:
        if builtins.isString l then l
        else if (l.licenseType or "simple") == "compound" then
          let s = lib.concatMapStringsSep " ${l.operator} " (expr true) l.licenses;
          in if nested then "(${s})" else s
        else l.spdxId or l.fullName or (throw "${p.name}: a license with neither an SPDX id nor a name");
      all = lib.toList (p.meta.license or [ ]);
    in
    if all == [ ] then "not declared; see its source" else lib.concatMapStringsSep ", " (expr false) all;
  homepage = p: lib.concatStringsSep " " (lib.toList (p.meta.homepage or [ ]));
  row = name: version: license: source: "| ${name} | ${version} | ${license} | ${source} |\n";

  noticeText = pkgs.writeText "NOTICE.md" (''
    # Notices: the tc8-harness build environment

    This image is the build environment of tc8-harness (${repository}), built by Nix from
    that repository's `flake.nix` and `nix/`, with nixpkgs at the revision its `flake.lock`
    records. Each program in it is conveyed under its own license. The tables name the
    components the environment lists; every other path under `/nix/store` is a dependency
    of one of them, and its license is in its source.

    ## Source

    The corresponding source of every path under `/nix/store` in this image is published
    beside it, in the same registry repository, under this image's tag followed by
    `-source`. That artifact's `index.tsv` names, for each store path, the archives,
    checkouts and patches it was built from; each is a `.tar.gz` of the artifact, and
    carries its license texts. It also holds the build instructions: nixpkgs at the pinned
    revision, and this repository at the commit the image was published from.

    ## sce-codegen

    `sce-codegen` is the SCXML Core Engine's code generator, built unmodified from revision
    ${sources.sce.rev} of ${sources.sce.url}. This image conveys it under
    AGPL-3.0-only with the SCE Linking Exception, whose texts, and the terms for code it
    generates, are in `sce/` beside this file. Its source, with the crates it is built
    with, is in the source artifact.

    ## CommonAPI code generators

    `commonapi-core-generator` and `commonapi-someip-generator` are COVESA's release
    archives, conveyed unmodified under EPL-2.0. Their source is the release tag of the
    repository each archive is published from, named in the table below; the archives
    themselves are in the source artifact.

    ## Built by this repository

    | Component | Version | License | Source |
    |---|---|---|---|
  '' + lib.concatMapStrings (c: row (lib.getName c.drv) (lib.getVersion c.drv) (licenseText c.drv) c.source) components
  + ''

    ## From nixpkgs

    | Package | Version | License | Homepage |
    |---|---|---|---|
  '' + lib.concatMapStrings (p: row (lib.getName p) (lib.getVersion p) (licenseText p) (homepage p)) tools);

  notices = pkgs.runCommand "tc8-harness-env-notices" { } ''
    doc=$out/share/doc/tc8-harness-env
    mkdir -p $doc/sce
    cp ${noticeText} "$doc/${noticeText.name}"
    for f in LICENSE LICENSE-AGPL-3.0.md LICENSE-EXCEPTION.md LICENSE-GENERATED.md \
             LICENSE-COMMERCIAL.md LICENSE-THIRD-PARTY.md; do
      cp ${sceSrc}/$f $doc/sce/$f
    done
  '';

  env = assert pinsAgree; pkgs.buildEnv {
    name = "tc8-harness-env";
    paths = (map (c: c.drv) components) ++ [ notices ] ++ tools;
    # Headers, programs and shared libraries, wherever a package splits them (libpcap
    # keeps its libpcap.so in a separate "lib" output).
    extraOutputsToInstall = [ "out" "bin" "dev" "lib" ];
    pathsToLink = [ "/bin" "/include" "/lib" "/share" "/etc" ];
  };

  # The variables a configure in this environment reads. One set, for the shell and the
  # image alike.
  envVars = {
    CMAKE_PREFIX_PATH = "${env}";
    SSL_CERT_FILE = "${pkgs.cacert}/etc/ssl/certs/ca-bundle.crt";
    GIT_SSL_CAINFO = "${pkgs.cacert}/etc/ssl/certs/ca-bundle.crt";
  };

  shell = pkgs.mkShellNoCC {
    packages = [ env ];
    env = envVars;
  };

  # The same environment as an OCI image, the form a CI job or a build machine runs.
  # Its root is the environment itself (/bin, /lib, /include, /share, /etc), so the
  # programs a caller looks for before it starts the container are on the image's own
  # PATH: GNU make 4.4 and ninja there are what let a runner hand the build its
  # jobserver, instead of the build fixing its parallelism when it starts.
  # sshd, which the ssh-remote topology's verification fixture starts, refuses to run
  # without its privilege-separation user.
  nss = pkgs.dockerTools.fakeNss.override {
    extraPasswdLines = [ "sshd:x:74:74:sshd privilege separation:/var/empty:/bin/false" ];
    extraGroupLines = [ "sshd:x:74:" ];
  };
  imageContents = [ env nss pkgs.dockerTools.usrBinEnv ];
  image = pkgs.dockerTools.buildLayeredImage {
    name = "tc8-harness-env";
    contents = imageContents;
    # /var/run is /run and /var/lock is /run/lock, as the FHS has them: iproute2
    # keeps the names of network namespaces under /var/run/netns, and the lwIP
    # fixture takes its lock in /var/lock.
    extraCommands = ''
      mkdir -p -m 1777 tmp
      mkdir -p root run
      mkdir -p -m 1777 run/lock
      ln -s ../run var/run
      ln -s ../run/lock var/lock
    '';
    config = {
      Env = [ "PATH=/bin" "HOME=/root" ]
        ++ lib.mapAttrsToList (name: value: "${name}=${value}") envVars;
      Cmd = [ "/bin/bash" ];
      Labels = {
        "org.opencontainers.image.source" = repository;
        "org.opencontainers.image.description" =
          "The tc8-harness build environment; notices in /share/doc/tc8-harness-env";
      };
    };
  };

  # Every store path the image holds (its `store-paths`), which is what the source
  # artifact must cover.
  image-closure = pkgs.closureInfo { rootPaths = imageContents; };

  # The image's recipe, source, publication and lock (nix/env-image.sh).
  env-image = pkgs.writeShellApplication {
    name = "env-image";
    runtimeInputs = with pkgs; [ coreutils findutils gawk gnused gnutar gzip jq skopeo oras ];
    text = ''
      export SSL_CERT_FILE="''${SSL_CERT_FILE:-${pkgs.cacert}/etc/ssl/certs/ca-bundle.crt}"
    '' + builtins.readFile ./env-image.sh;
  };
in
{
  packages = {
    inherit boost vsomeip commonapi-core-runtime commonapi-someip-runtime
      commonapi-core-generator commonapi-someip-generator sce-codegen googletest notices env
      image image-closure env-image;
  };
  inherit shell envVars;
}
