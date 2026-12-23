PRAGMA user_version=0;
BEGIN TRANSACTION;
CREATE TABLE change_ops (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    change_id INTEGER NOT NULL REFERENCES changes(id) ON DELETE CASCADE,
                    seq INTEGER NOT NULL,
                    op_kind TEXT NOT NULL,
                    target TEXT NOT NULL DEFAULT '',
                    existed_before INTEGER NOT NULL DEFAULT 0,
                    before_text TEXT NOT NULL DEFAULT '',
                    after_text TEXT NOT NULL DEFAULT '',
                    forward_json TEXT NOT NULL DEFAULT '{}',
                    inverse_json TEXT NOT NULL DEFAULT '{}'
                );
INSERT INTO "change_ops" VALUES(1,1,0,'bwrap_profile','/home/old/.config/blocker/bwrap/org.example.viewer.json',0,'','{
  "app_id": "org.example.viewer",
  "app_name": "",
  "exec_cmd": "cat --number %F",
  "desktop_filename": "org.example.viewer.desktop",
  "share_net": false,
  "unshare_user": false,
  "unshare_ipc": true,
  "unshare_pid": true,
  "unshare_uts": true,
  "die_with_parent": true,
  "new_session": false,
  "wayland": true,
  "x11": false,
  "audio_pipewire": false,
  "dbus_session": true,
  "dbus_system": false,
  "gpu_dri": true,
  "camera": true,
  "usb_devices": false,
  "home_mode": "sandbox",
  "mount_opt_ro": true,
  "mount_etc_ro": true,
  "hide_ssh_gpg": true,
  "clear_env": false,
  "xdg_folders": {
    "Downloads": "rw",
    "Documents": "ro",
    "Pictures": "none",
    "Music": "none",
    "Videos": "none",
    "Desktop": "none"
  },
  "extra_binds": [],
  "custom_args": []
}
','{"app_id": "org.example.viewer", "path": "/home/old/.config/blocker/bwrap/org.example.viewer.json"}','{"op": "restore_bwrap_file", "path": "/home/old/.config/blocker/bwrap/org.example.viewer.json", "existed_before": false, "content": ""}');
INSERT INTO "change_ops" VALUES(2,2,0,'bwrap_profile','/home/old/.config/blocker/bwrap/org.example.viewer.json',1,'{
  "app_id": "org.example.viewer",
  "app_name": "",
  "exec_cmd": "cat --number %F",
  "desktop_filename": "org.example.viewer.desktop",
  "share_net": false,
  "unshare_user": false,
  "unshare_ipc": true,
  "unshare_pid": true,
  "unshare_uts": true,
  "die_with_parent": true,
  "new_session": false,
  "wayland": true,
  "x11": false,
  "audio_pipewire": false,
  "dbus_session": true,
  "dbus_system": false,
  "gpu_dri": true,
  "camera": true,
  "usb_devices": false,
  "home_mode": "sandbox",
  "mount_opt_ro": true,
  "mount_etc_ro": true,
  "hide_ssh_gpg": true,
  "clear_env": false,
  "xdg_folders": {
    "Downloads": "rw",
    "Documents": "ro",
    "Pictures": "none",
    "Music": "none",
    "Videos": "none",
    "Desktop": "none"
  },
  "extra_binds": [],
  "custom_args": []
}
','{
  "app_id": "org.example.viewer",
  "app_name": "",
  "exec_cmd": "cat --number %F",
  "desktop_filename": "org.example.viewer.desktop",
  "share_net": false,
  "unshare_user": false,
  "unshare_ipc": true,
  "unshare_pid": true,
  "unshare_uts": true,
  "die_with_parent": true,
  "new_session": false,
  "wayland": true,
  "x11": false,
  "audio_pipewire": false,
  "dbus_session": true,
  "dbus_system": false,
  "gpu_dri": true,
  "camera": true,
  "usb_devices": false,
  "home_mode": "sandbox",
  "mount_opt_ro": true,
  "mount_etc_ro": true,
  "hide_ssh_gpg": true,
  "clear_env": false,
  "xdg_folders": {
    "Downloads": "rw",
    "Documents": "ro",
    "Pictures": "none",
    "Music": "none",
    "Videos": "none",
    "Desktop": "none"
  },
  "extra_binds": [],
  "custom_args": []
}
','{"app_id": "org.example.viewer", "path": "/home/old/.config/blocker/bwrap/org.example.viewer.json"}','{"op": "restore_bwrap_file", "path": "/home/old/.config/blocker/bwrap/org.example.viewer.json", "existed_before": true, "content": "{\n  \"app_id\": \"org.example.viewer\",\n  \"app_name\": \"\",\n  \"exec_cmd\": \"cat --number %F\",\n  \"desktop_filename\": \"org.example.viewer.desktop\",\n  \"share_net\": false,\n  \"unshare_user\": false,\n  \"unshare_ipc\": true,\n  \"unshare_pid\": true,\n  \"unshare_uts\": true,\n  \"die_with_parent\": true,\n  \"new_session\": false,\n  \"wayland\": true,\n  \"x11\": false,\n  \"audio_pipewire\": false,\n  \"dbus_session\": true,\n  \"dbus_system\": false,\n  \"gpu_dri\": true,\n  \"camera\": true,\n  \"usb_devices\": false,\n  \"home_mode\": \"sandbox\",\n  \"mount_opt_ro\": true,\n  \"mount_etc_ro\": true,\n  \"hide_ssh_gpg\": true,\n  \"clear_env\": false,\n  \"xdg_folders\": {\n    \"Downloads\": \"rw\",\n    \"Documents\": \"ro\",\n    \"Pictures\": \"none\",\n    \"Music\": \"none\",\n    \"Videos\": \"none\",\n    \"Desktop\": \"none\"\n  },\n  \"extra_binds\": [],\n  \"custom_args\": []\n}\n"}');
INSERT INTO "change_ops" VALUES(3,2,1,'bwrap_desktop','/home/old/.local/share/applications/org.example.viewer.desktop',0,'','[Desktop Entry]
Type=Application
Name=Viewer
Comment=Looks at things
Exec=/home/old/.local/bin/blocker-bwrap-exec --app-id org.example.viewer -- %F
Icon=viewer
Categories=Graphics;Viewer;
MimeType=image/png;

X-Blocker-Bwrap=true
X-Blocker-Orig-Exec=cat --number %F
Actions=new;BlockerUnsandboxed;
[Desktop Action new]
Name=New Window
Exec=cat --new

[Desktop Action BlockerUnsandboxed]
Name=Launch Without Blocker Sandbox
Exec=cat --number %F
','{"app_id": "org.example.viewer", "path": "/home/old/.local/share/applications/org.example.viewer.desktop"}','{"op": "restore_bwrap_file", "path": "/home/old/.local/share/applications/org.example.viewer.desktop", "existed_before": false, "content": ""}');
INSERT INTO "change_ops" VALUES(4,3,0,'bwrap_profile','/home/old/.config/blocker/bwrap/org.example.viewer.json',1,'{
  "app_id": "org.example.viewer",
  "app_name": "",
  "exec_cmd": "cat --number %F",
  "desktop_filename": "org.example.viewer.desktop",
  "share_net": false,
  "unshare_user": false,
  "unshare_ipc": true,
  "unshare_pid": true,
  "unshare_uts": true,
  "die_with_parent": true,
  "new_session": false,
  "wayland": true,
  "x11": false,
  "audio_pipewire": false,
  "dbus_session": true,
  "dbus_system": false,
  "gpu_dri": true,
  "camera": true,
  "usb_devices": false,
  "home_mode": "sandbox",
  "mount_opt_ro": true,
  "mount_etc_ro": true,
  "hide_ssh_gpg": true,
  "clear_env": false,
  "xdg_folders": {
    "Downloads": "rw",
    "Documents": "ro",
    "Pictures": "none",
    "Music": "none",
    "Videos": "none",
    "Desktop": "none"
  },
  "extra_binds": [],
  "custom_args": []
}
','{
  "app_id": "org.example.viewer",
  "app_name": "",
  "exec_cmd": "cat --number %F",
  "desktop_filename": "org.example.viewer.desktop",
  "share_net": false,
  "unshare_user": false,
  "unshare_ipc": true,
  "unshare_pid": true,
  "unshare_uts": true,
  "die_with_parent": true,
  "new_session": false,
  "wayland": true,
  "x11": false,
  "audio_pipewire": false,
  "dbus_session": true,
  "dbus_system": false,
  "gpu_dri": true,
  "camera": false,
  "usb_devices": false,
  "home_mode": "sandbox",
  "mount_opt_ro": true,
  "mount_etc_ro": true,
  "hide_ssh_gpg": true,
  "clear_env": false,
  "xdg_folders": {
    "Downloads": "rw",
    "Documents": "ro",
    "Pictures": "none",
    "Music": "none",
    "Videos": "none",
    "Desktop": "none"
  },
  "extra_binds": [],
  "custom_args": []
}
','{"app_id": "org.example.viewer", "path": "/home/old/.config/blocker/bwrap/org.example.viewer.json"}','{"op": "restore_bwrap_file", "path": "/home/old/.config/blocker/bwrap/org.example.viewer.json", "existed_before": true, "content": "{\n  \"app_id\": \"org.example.viewer\",\n  \"app_name\": \"\",\n  \"exec_cmd\": \"cat --number %F\",\n  \"desktop_filename\": \"org.example.viewer.desktop\",\n  \"share_net\": false,\n  \"unshare_user\": false,\n  \"unshare_ipc\": true,\n  \"unshare_pid\": true,\n  \"unshare_uts\": true,\n  \"die_with_parent\": true,\n  \"new_session\": false,\n  \"wayland\": true,\n  \"x11\": false,\n  \"audio_pipewire\": false,\n  \"dbus_session\": true,\n  \"dbus_system\": false,\n  \"gpu_dri\": true,\n  \"camera\": true,\n  \"usb_devices\": false,\n  \"home_mode\": \"sandbox\",\n  \"mount_opt_ro\": true,\n  \"mount_etc_ro\": true,\n  \"hide_ssh_gpg\": true,\n  \"clear_env\": false,\n  \"xdg_folders\": {\n    \"Downloads\": \"rw\",\n    \"Documents\": \"ro\",\n    \"Pictures\": \"none\",\n    \"Music\": \"none\",\n    \"Videos\": \"none\",\n    \"Desktop\": \"none\"\n  },\n  \"extra_binds\": [],\n  \"custom_args\": []\n}\n"}');
CREATE TABLE changes (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    created_at REAL NOT NULL,
                    layer TEXT NOT NULL,
                    subject TEXT NOT NULL,
                    title TEXT NOT NULL,
                    status TEXT NOT NULL DEFAULT 'applied',
                    problem_reason TEXT NOT NULL DEFAULT '',
                    reverted_at REAL,
                    reverted_by_id INTEGER,
                    is_revert_of INTEGER
                );
INSERT INTO "changes" VALUES(1,1798023648.473073,'bwrap','org.example.viewer','Saved Bubblewrap profile for org.example.viewer (offline (--unshare-net))','applied','',NULL,NULL,NULL);
INSERT INTO "changes" VALUES(2,1798023648.4779015,'bwrap','org.example.viewer','Enabled sandboxed .desktop launcher for Viewer','applied','',NULL,NULL,NULL);
INSERT INTO "changes" VALUES(3,1798023648.4797828,'bwrap','org.example.viewer','Saved Bubblewrap profile for org.example.viewer (offline (--unshare-net))','applied','',NULL,NULL,NULL);
CREATE TABLE incidents (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    detected_at REAL NOT NULL,
                    change_id INTEGER REFERENCES changes(id) ON DELETE SET NULL,
                    source TEXT NOT NULL,
                    subject TEXT NOT NULL,
                    detail TEXT NOT NULL,
                    resolved INTEGER NOT NULL DEFAULT 0
                );
CREATE INDEX idx_changes_subject ON changes(subject);
CREATE INDEX idx_changes_status ON changes(status);
CREATE INDEX idx_incidents_change ON incidents(change_id);
DELETE FROM "sqlite_sequence";
INSERT INTO "sqlite_sequence" VALUES('changes',3);
INSERT INTO "sqlite_sequence" VALUES('change_ops',4);
COMMIT;
