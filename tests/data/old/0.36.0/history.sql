PRAGMA user_version=2;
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
  "app_name": "Viewer",
  "exec_cmd": "cat --number %F",
  "desktop_filename": "org.example.viewer.desktop",
  "share_net": false,
  "unshare_user": false,
  "unshare_ipc": true,
  "unshare_pid": true,
  "unshare_uts": true,
  "die_with_parent": true,
  "new_session": true,
  "wayland": true,
  "x11": true,
  "wayland_control": false,
  "audio_pipewire": false,
  "dbus_session": true,
  "dbus_unfiltered": false,
  "dbus_talk": [
    "org.freedesktop.portal.*",
    "org.freedesktop.Notifications",
    "org.kde.StatusNotifierWatcher",
    "org.freedesktop.ScreenSaver",
    "org.a11y.Bus"
  ],
  "dbus_own": [],
  "dbus_system": false,
  "gpu_dri": true,
  "camera": true,
  "usb_devices": false,
  "home_mode": "sandbox",
  "mount_opt_ro": true,
  "mount_etc_ro": true,
  "hide_ssh_gpg": true,
  "protect_startup": true,
  "hide_private": false,
  "hide_others": false,
  "drives": "none",
  "clear_env": false,
  "scrub_secrets": true,
  "seccomp": true,
  "landlock_scope": true,
  "network_isolation": "host",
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
  "app_name": "Viewer",
  "exec_cmd": "cat --number %F",
  "desktop_filename": "org.example.viewer.desktop",
  "share_net": false,
  "unshare_user": false,
  "unshare_ipc": true,
  "unshare_pid": true,
  "unshare_uts": true,
  "die_with_parent": true,
  "new_session": true,
  "wayland": true,
  "x11": true,
  "wayland_control": false,
  "audio_pipewire": false,
  "dbus_session": true,
  "dbus_unfiltered": false,
  "dbus_talk": [
    "org.freedesktop.portal.*",
    "org.freedesktop.Notifications",
    "org.kde.StatusNotifierWatcher",
    "org.freedesktop.ScreenSaver",
    "org.a11y.Bus"
  ],
  "dbus_own": [],
  "dbus_system": false,
  "gpu_dri": true,
  "camera": true,
  "usb_devices": false,
  "home_mode": "sandbox",
  "mount_opt_ro": true,
  "mount_etc_ro": true,
  "hide_ssh_gpg": true,
  "protect_startup": true,
  "hide_private": false,
  "hide_others": false,
  "drives": "none",
  "clear_env": false,
  "scrub_secrets": true,
  "seccomp": true,
  "landlock_scope": true,
  "network_isolation": "host",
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
  "app_name": "Viewer",
  "exec_cmd": "cat --number %F",
  "desktop_filename": "org.example.viewer.desktop",
  "share_net": false,
  "unshare_user": false,
  "unshare_ipc": true,
  "unshare_pid": true,
  "unshare_uts": true,
  "die_with_parent": true,
  "new_session": true,
  "wayland": true,
  "x11": true,
  "wayland_control": false,
  "audio_pipewire": false,
  "dbus_session": true,
  "dbus_unfiltered": false,
  "dbus_talk": [
    "org.freedesktop.portal.*",
    "org.freedesktop.Notifications",
    "org.kde.StatusNotifierWatcher",
    "org.freedesktop.ScreenSaver",
    "org.a11y.Bus"
  ],
  "dbus_own": [],
  "dbus_system": false,
  "gpu_dri": true,
  "camera": true,
  "usb_devices": false,
  "home_mode": "sandbox",
  "mount_opt_ro": true,
  "mount_etc_ro": true,
  "hide_ssh_gpg": true,
  "protect_startup": true,
  "hide_private": false,
  "hide_others": false,
  "drives": "none",
  "clear_env": false,
  "scrub_secrets": true,
  "seccomp": true,
  "landlock_scope": true,
  "network_isolation": "host",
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
','{"app_id": "org.example.viewer", "path": "/home/old/.config/blocker/bwrap/org.example.viewer.json"}','{"op": "restore_bwrap_file", "path": "/home/old/.config/blocker/bwrap/org.example.viewer.json", "existed_before": true, "content": "{\n  \"app_id\": \"org.example.viewer\",\n  \"app_name\": \"Viewer\",\n  \"exec_cmd\": \"cat --number %F\",\n  \"desktop_filename\": \"org.example.viewer.desktop\",\n  \"share_net\": false,\n  \"unshare_user\": false,\n  \"unshare_ipc\": true,\n  \"unshare_pid\": true,\n  \"unshare_uts\": true,\n  \"die_with_parent\": true,\n  \"new_session\": true,\n  \"wayland\": true,\n  \"x11\": true,\n  \"wayland_control\": false,\n  \"audio_pipewire\": false,\n  \"dbus_session\": true,\n  \"dbus_unfiltered\": false,\n  \"dbus_talk\": [\n    \"org.freedesktop.portal.*\",\n    \"org.freedesktop.Notifications\",\n    \"org.kde.StatusNotifierWatcher\",\n    \"org.freedesktop.ScreenSaver\",\n    \"org.a11y.Bus\"\n  ],\n  \"dbus_own\": [],\n  \"dbus_system\": false,\n  \"gpu_dri\": true,\n  \"camera\": true,\n  \"usb_devices\": false,\n  \"home_mode\": \"sandbox\",\n  \"mount_opt_ro\": true,\n  \"mount_etc_ro\": true,\n  \"hide_ssh_gpg\": true,\n  \"protect_startup\": true,\n  \"hide_private\": false,\n  \"hide_others\": false,\n  \"drives\": \"none\",\n  \"clear_env\": false,\n  \"scrub_secrets\": true,\n  \"seccomp\": true,\n  \"landlock_scope\": true,\n  \"network_isolation\": \"host\",\n  \"xdg_folders\": {\n    \"Downloads\": \"rw\",\n    \"Documents\": \"ro\",\n    \"Pictures\": \"none\",\n    \"Music\": \"none\",\n    \"Videos\": \"none\",\n    \"Desktop\": \"none\"\n  },\n  \"extra_binds\": [],\n  \"custom_args\": []\n}\n"}');
INSERT INTO "change_ops" VALUES(3,2,1,'bwrap_desktop','/home/old/.config/autostart/org.example.viewer.desktop',1,'[Desktop Entry]
Type=Application
Name=Viewer
Exec=cat --number --tray
','[Desktop Entry]
Type=Application
Name=Viewer
Exec=/bin/sh -c "[ -x /home/old/.local/bin/blocker-bwrap-exec ] && exec /home/old/.local/bin/blocker-bwrap-exec --app-id org.example.viewer -- --tray; exec cat --number --tray"
X-Blocker-Bwrap=true
X-Blocker-Orig-Exec=cat --number --tray
','{"app_id": "org.example.viewer", "path": "/home/old/.config/autostart/org.example.viewer.desktop"}','{"op": "restore_bwrap_file", "path": "/home/old/.config/autostart/org.example.viewer.desktop", "existed_before": true, "content": "[Desktop Entry]\nType=Application\nName=Viewer\nExec=cat --number --tray\n"}');
INSERT INTO "change_ops" VALUES(4,3,0,'bwrap_profile','/home/old/.config/blocker/bwrap/org.example.viewer.json',1,'{
  "app_id": "org.example.viewer",
  "app_name": "Viewer",
  "exec_cmd": "cat --number %F",
  "desktop_filename": "org.example.viewer.desktop",
  "share_net": false,
  "unshare_user": false,
  "unshare_ipc": true,
  "unshare_pid": true,
  "unshare_uts": true,
  "die_with_parent": true,
  "new_session": true,
  "wayland": true,
  "x11": true,
  "wayland_control": false,
  "audio_pipewire": false,
  "dbus_session": true,
  "dbus_unfiltered": false,
  "dbus_talk": [
    "org.freedesktop.portal.*",
    "org.freedesktop.Notifications",
    "org.kde.StatusNotifierWatcher",
    "org.freedesktop.ScreenSaver",
    "org.a11y.Bus"
  ],
  "dbus_own": [],
  "dbus_system": false,
  "gpu_dri": true,
  "camera": true,
  "usb_devices": false,
  "home_mode": "sandbox",
  "mount_opt_ro": true,
  "mount_etc_ro": true,
  "hide_ssh_gpg": true,
  "protect_startup": true,
  "hide_private": false,
  "hide_others": false,
  "drives": "none",
  "clear_env": false,
  "scrub_secrets": true,
  "seccomp": true,
  "landlock_scope": true,
  "network_isolation": "host",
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
  "app_name": "Viewer",
  "exec_cmd": "cat --number %F",
  "desktop_filename": "org.example.viewer.desktop",
  "share_net": false,
  "unshare_user": false,
  "unshare_ipc": true,
  "unshare_pid": true,
  "unshare_uts": true,
  "die_with_parent": true,
  "new_session": true,
  "wayland": true,
  "x11": true,
  "wayland_control": false,
  "audio_pipewire": false,
  "dbus_session": true,
  "dbus_unfiltered": false,
  "dbus_talk": [
    "org.freedesktop.portal.*",
    "org.freedesktop.Notifications",
    "org.kde.StatusNotifierWatcher",
    "org.freedesktop.ScreenSaver",
    "org.a11y.Bus"
  ],
  "dbus_own": [],
  "dbus_system": false,
  "gpu_dri": true,
  "camera": true,
  "usb_devices": false,
  "home_mode": "sandbox",
  "mount_opt_ro": true,
  "mount_etc_ro": true,
  "hide_ssh_gpg": true,
  "protect_startup": true,
  "hide_private": false,
  "hide_others": false,
  "drives": "none",
  "clear_env": false,
  "scrub_secrets": true,
  "seccomp": true,
  "landlock_scope": true,
  "network_isolation": "host",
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
','{"app_id": "org.example.viewer", "path": "/home/old/.config/blocker/bwrap/org.example.viewer.json"}','{"op": "restore_bwrap_file", "path": "/home/old/.config/blocker/bwrap/org.example.viewer.json", "existed_before": true, "content": "{\n  \"app_id\": \"org.example.viewer\",\n  \"app_name\": \"Viewer\",\n  \"exec_cmd\": \"cat --number %F\",\n  \"desktop_filename\": \"org.example.viewer.desktop\",\n  \"share_net\": false,\n  \"unshare_user\": false,\n  \"unshare_ipc\": true,\n  \"unshare_pid\": true,\n  \"unshare_uts\": true,\n  \"die_with_parent\": true,\n  \"new_session\": true,\n  \"wayland\": true,\n  \"x11\": true,\n  \"wayland_control\": false,\n  \"audio_pipewire\": false,\n  \"dbus_session\": true,\n  \"dbus_unfiltered\": false,\n  \"dbus_talk\": [\n    \"org.freedesktop.portal.*\",\n    \"org.freedesktop.Notifications\",\n    \"org.kde.StatusNotifierWatcher\",\n    \"org.freedesktop.ScreenSaver\",\n    \"org.a11y.Bus\"\n  ],\n  \"dbus_own\": [],\n  \"dbus_system\": false,\n  \"gpu_dri\": true,\n  \"camera\": true,\n  \"usb_devices\": false,\n  \"home_mode\": \"sandbox\",\n  \"mount_opt_ro\": true,\n  \"mount_etc_ro\": true,\n  \"hide_ssh_gpg\": true,\n  \"protect_startup\": true,\n  \"hide_private\": false,\n  \"hide_others\": false,\n  \"drives\": \"none\",\n  \"clear_env\": false,\n  \"scrub_secrets\": true,\n  \"seccomp\": true,\n  \"landlock_scope\": true,\n  \"network_isolation\": \"host\",\n  \"xdg_folders\": {\n    \"Downloads\": \"rw\",\n    \"Documents\": \"ro\",\n    \"Pictures\": \"none\",\n    \"Music\": \"none\",\n    \"Videos\": \"none\",\n    \"Desktop\": \"none\"\n  },\n  \"extra_binds\": [],\n  \"custom_args\": []\n}\n"}');
INSERT INTO "change_ops" VALUES(5,3,1,'bwrap_desktop','/home/old/.local/share/applications/org.example.viewer.desktop',0,'','[Desktop Entry]
Type=Application
Name=Viewer
Comment=Looks at things
Exec=/bin/sh -c "[ -x /home/old/.local/bin/blocker-bwrap-exec ] && exec /home/old/.local/bin/blocker-bwrap-exec --app-id org.example.viewer -- \\"\\$@\\"; exec cat --number \\"\\$@\\"" sh %F
X-Blocker-Bwrap=true
X-Blocker-Orig-Exec=cat --number %F
X-Blocker-Copy=true
Icon=viewer
Categories=Graphics;Viewer;
MimeType=image/png;
Actions=new;BlockerUnsandboxed;

[Desktop Action new]
Name=New Window
Exec=/bin/sh -c "[ -x /home/old/.local/bin/blocker-bwrap-exec ] && exec /home/old/.local/bin/blocker-bwrap-exec --app-id org.example.viewer -- --new; exec cat --new"
X-Blocker-Orig-Exec=cat --new

[Desktop Action BlockerUnsandboxed]
Name=Launch Without Blocker Sandbox
Exec=cat --number %F
','{"app_id": "org.example.viewer", "path": "/home/old/.local/share/applications/org.example.viewer.desktop"}','{"op": "restore_bwrap_file", "path": "/home/old/.local/share/applications/org.example.viewer.desktop", "existed_before": false, "content": ""}');
INSERT INTO "change_ops" VALUES(6,4,0,'bwrap_profile','/home/old/.config/blocker/bwrap/org.example.viewer.json',1,'{
  "app_id": "org.example.viewer",
  "app_name": "Viewer",
  "exec_cmd": "cat --number %F",
  "desktop_filename": "org.example.viewer.desktop",
  "share_net": false,
  "unshare_user": false,
  "unshare_ipc": true,
  "unshare_pid": true,
  "unshare_uts": true,
  "die_with_parent": true,
  "new_session": true,
  "wayland": true,
  "x11": true,
  "wayland_control": false,
  "audio_pipewire": false,
  "dbus_session": true,
  "dbus_unfiltered": false,
  "dbus_talk": [
    "org.freedesktop.portal.*",
    "org.freedesktop.Notifications",
    "org.kde.StatusNotifierWatcher",
    "org.freedesktop.ScreenSaver",
    "org.a11y.Bus"
  ],
  "dbus_own": [],
  "dbus_system": false,
  "gpu_dri": true,
  "camera": true,
  "usb_devices": false,
  "home_mode": "sandbox",
  "mount_opt_ro": true,
  "mount_etc_ro": true,
  "hide_ssh_gpg": true,
  "protect_startup": true,
  "hide_private": false,
  "hide_others": false,
  "drives": "none",
  "clear_env": false,
  "scrub_secrets": true,
  "seccomp": true,
  "landlock_scope": true,
  "network_isolation": "host",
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
  "app_name": "Viewer",
  "exec_cmd": "cat --number %F",
  "desktop_filename": "org.example.viewer.desktop",
  "share_net": false,
  "unshare_user": false,
  "unshare_ipc": true,
  "unshare_pid": true,
  "unshare_uts": true,
  "die_with_parent": true,
  "new_session": true,
  "wayland": true,
  "x11": true,
  "wayland_control": false,
  "audio_pipewire": false,
  "dbus_session": true,
  "dbus_unfiltered": false,
  "dbus_talk": [
    "org.freedesktop.portal.*",
    "org.freedesktop.Notifications",
    "org.kde.StatusNotifierWatcher",
    "org.freedesktop.ScreenSaver",
    "org.a11y.Bus"
  ],
  "dbus_own": [],
  "dbus_system": false,
  "gpu_dri": true,
  "camera": false,
  "usb_devices": false,
  "home_mode": "sandbox",
  "mount_opt_ro": true,
  "mount_etc_ro": true,
  "hide_ssh_gpg": true,
  "protect_startup": true,
  "hide_private": false,
  "hide_others": false,
  "drives": "none",
  "clear_env": false,
  "scrub_secrets": true,
  "seccomp": true,
  "landlock_scope": true,
  "network_isolation": "host",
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
','{"app_id": "org.example.viewer", "path": "/home/old/.config/blocker/bwrap/org.example.viewer.json"}','{"op": "restore_bwrap_file", "path": "/home/old/.config/blocker/bwrap/org.example.viewer.json", "existed_before": true, "content": "{\n  \"app_id\": \"org.example.viewer\",\n  \"app_name\": \"Viewer\",\n  \"exec_cmd\": \"cat --number %F\",\n  \"desktop_filename\": \"org.example.viewer.desktop\",\n  \"share_net\": false,\n  \"unshare_user\": false,\n  \"unshare_ipc\": true,\n  \"unshare_pid\": true,\n  \"unshare_uts\": true,\n  \"die_with_parent\": true,\n  \"new_session\": true,\n  \"wayland\": true,\n  \"x11\": true,\n  \"wayland_control\": false,\n  \"audio_pipewire\": false,\n  \"dbus_session\": true,\n  \"dbus_unfiltered\": false,\n  \"dbus_talk\": [\n    \"org.freedesktop.portal.*\",\n    \"org.freedesktop.Notifications\",\n    \"org.kde.StatusNotifierWatcher\",\n    \"org.freedesktop.ScreenSaver\",\n    \"org.a11y.Bus\"\n  ],\n  \"dbus_own\": [],\n  \"dbus_system\": false,\n  \"gpu_dri\": true,\n  \"camera\": true,\n  \"usb_devices\": false,\n  \"home_mode\": \"sandbox\",\n  \"mount_opt_ro\": true,\n  \"mount_etc_ro\": true,\n  \"hide_ssh_gpg\": true,\n  \"protect_startup\": true,\n  \"hide_private\": false,\n  \"hide_others\": false,\n  \"drives\": \"none\",\n  \"clear_env\": false,\n  \"scrub_secrets\": true,\n  \"seccomp\": true,\n  \"landlock_scope\": true,\n  \"network_isolation\": \"host\",\n  \"xdg_folders\": {\n    \"Downloads\": \"rw\",\n    \"Documents\": \"ro\",\n    \"Pictures\": \"none\",\n    \"Music\": \"none\",\n    \"Videos\": \"none\",\n    \"Desktop\": \"none\"\n  },\n  \"extra_binds\": [],\n  \"custom_args\": []\n}\n"}');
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
                , txid TEXT);
INSERT INTO "changes" VALUES(1,1798023650.9683144,'bwrap','org.example.viewer','Saved Bubblewrap profile for Viewer (offline (--unshare-net))','applied','',NULL,NULL,NULL,NULL);
INSERT INTO "changes" VALUES(2,1798023651.1079278,'bwrap','org.example.viewer','Sandboxed Viewer''s login autostart (org.example.viewer.desktop)','applied','',NULL,NULL,NULL,NULL);
INSERT INTO "changes" VALUES(3,1798023651.1107464,'bwrap','org.example.viewer','Enabled sandboxed .desktop launcher for Viewer','applied','',NULL,NULL,NULL,NULL);
INSERT INTO "changes" VALUES(4,1798023651.3547068,'bwrap','org.example.viewer','Saved Bubblewrap profile for Viewer (offline (--unshare-net))','applied','',NULL,NULL,NULL,NULL);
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
CREATE INDEX idx_ops_change ON change_ops(change_id);
DELETE FROM "sqlite_sequence";
INSERT INTO "sqlite_sequence" VALUES('changes',4);
INSERT INTO "sqlite_sequence" VALUES('change_ops',6);
COMMIT;
