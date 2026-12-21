# Every piece of the tc8-harness build environment, built from what this repository
# declares: the toolchain from nixpkgs (pinned by flake.lock), the SOME/IP stack from
# third_party/someip-stack.json, the SCE generator and googletest from nix/sources.json.
# flake.nix only exposes them.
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
  };

  vsomeip = stdenv.mkDerivation {
    pname = "vsomeip";
    version = "submodule";
    src = tree + "/third_party/vsomeip";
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
  };
  commonapi-core-generator = generator "commonapi_core_generator" "commonapi-core-generator";
  commonapi-someip-generator = generator "commonapi_someip_generator" "commonapi-someip-generator";

  # The SCE generator. Its build script stamps the commit it is built from into the
  # binary by asking git, and the CMake pin check compares that stamp with
  # third_party/sce/VERSION, so the source keeps a .git (fetchgit's leaveDotGit, which
  # makes that directory deterministic). Without it the stamp reads "unknown" and the
  # pin check can only report that it could not run.
  sceSrc = pkgs.fetchgit {
    inherit (sources.sce) url rev hash;
    leaveDotGit = true;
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
  };

  # What a build, a test run and the on-wire suites need. The orchestrator's netns
  # topology drives iproute2, sysctl, ethtool, ping, unshare and mount.
  tools = with pkgs; [
    stdenv.cc stdenv.cc.bintools cmake gnumake ninja pkg-config ccache
    python3 git openssh cacert jq
    coreutils-full bashInteractive findutils gnugrep gnused gawk which diffutils
    gnupatch quilt gzip gnutar xz unzip curl file
    libpcap libtins
    cargo rustc
    iproute2 procps ethtool iputils util-linux libcap tcpdump
  ];

  env = assert pinsAgree; pkgs.buildEnv {
    name = "tc8-harness-env";
    paths = [
      boost vsomeip commonapi-core-runtime commonapi-someip-runtime
      commonapi-core-generator commonapi-someip-generator sce-codegen googletest
    ] ++ tools;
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
  image = pkgs.dockerTools.buildLayeredImage {
    name = "tc8-harness-env";
    contents = [ env pkgs.dockerTools.fakeNss pkgs.dockerTools.usrBinEnv ];
    extraCommands = ''
      mkdir -p -m 1777 tmp
      mkdir -p root
    '';
    config = {
      Env = [ "PATH=/bin" "HOME=/root" ]
        ++ lib.mapAttrsToList (name: value: "${name}=${value}") envVars;
      Cmd = [ "/bin/bash" ];
    };
  };
in
{
  packages = {
    inherit boost vsomeip commonapi-core-runtime commonapi-someip-runtime
      commonapi-core-generator commonapi-someip-generator sce-codegen googletest env image;
  };
  inherit shell envVars;
}
