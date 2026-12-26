{ pkgs ? import <nixpkgs> {} }:

pkgs.rustPlatform.buildRustPackage {
  pname = "arkhe-os";
  version = "0.1.0";

  src = ../..;

  cargoLock = {
    lockFile = ../../Cargo.lock;
  };

  nativeBuildInputs = [ pkgs.pkg-config ];
  buildInputs = [ pkgs.openssl ];

  meta = with pkgs.lib; {
    description = "Sistema operacional determinístico e verificável (CLI, TUI, daemons e MCP Server)";
    homepage = "https://github.com/rafael-arkhe/arkhe-os";
    license = licenses.agpl3Only;
    maintainers = [ ];
  };
}
