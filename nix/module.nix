# An aza node as a systemd unit, keeping its database in /var/lib/aza-node.
{
  config,
  lib,
  ...
}:
let
  cfg = config.services.aza-node;
in
{
  options.services.aza-node = {
    enable = lib.mkEnableOption "an aza node";
    package = lib.mkOption { type = lib.types.package; };
    url = lib.mkOption {
      type = lib.types.str;
      description = "The node's public URL.";
      example = "https://node.aza.network";
    };
    port = lib.mkOption {
      type = lib.types.port;
      default = 3040;
    };
    maxTotal = lib.mkOption {
      type = lib.types.int;
      default = 5000000000;
      description = "Bytes of everything but files the node stores at most, for everyone.";
    };
    maxFiles = lib.mkOption {
      type = lib.types.int;
      default = 4294967296;
      description = "Bytes of files (books, music) the node stores at most, for everyone.";
    };
    fileQuota = lib.mkOption {
      type = lib.types.int;
      default = 2147483648;
      description = "Bytes of files the node stores at most for one account.";
    };
    slice = lib.mkOption {
      type = lib.types.str;
      default = "system.slice";
    };
  };

  config = lib.mkIf cfg.enable {
    systemd.services.aza-node = {
      description = "aza node";
      after = [ "network-online.target" "time-sync.target" ];
      wants = [ "network-online.target" ];
      wantedBy = [ "multi-user.target" ];
      # glibc keeps freed memory for each of many threads otherwise.
      environment.MALLOC_ARENA_MAX = "2";
      serviceConfig = {
        ExecStart = lib.concatStringsSep " " [
          (lib.getExe cfg.package)
          "--url ${cfg.url}"
          "--listen 127.0.0.1:${toString cfg.port}"
          "--db /var/lib/aza-node/aza-node.db"
          "--max-total ${toString cfg.maxTotal}"
          "--max-files ${toString cfg.maxFiles}"
          "--file-quota ${toString cfg.fileQuota}"
        ];
        DynamicUser = true;
        # The chunks' folder too, so a backup of it always finds one.
        StateDirectory = [ "aza-node" "aza-node/aza-node.db.chunks" ];
        StateDirectoryMode = "0700";
        ProtectSystem = "strict";
        ProtectHome = true;
        PrivateTmp = true;
        PrivateDevices = true;
        NoNewPrivileges = true;
        RestrictAddressFamilies = [
          "AF_UNIX"
          "AF_INET"
          "AF_INET6"
        ];
        CapabilityBoundingSet = "";
        SystemCallFilter = [ "@system-service" ];
        UMask = "0077";
        MemoryMax = "1G";
        # The usual 1,024 is as many connections as one person can open.
        LimitNOFILE = 16384;
        Slice = cfg.slice;
        Restart = "always";
        RestartSec = "2s";
      };
    };
  };
}
