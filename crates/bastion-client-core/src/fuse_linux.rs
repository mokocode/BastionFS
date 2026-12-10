//! Linux FUSE3 mount adapter backed by `BastionClient` (QUIC/mTLS).
//! Enabled on Linux with `--features fuse`.

use crate::BastionClient;
use bastion_proto::{EntryKind, FileAttr as BastionAttr};
use fuser::{
    FileAttr, FileType, Filesystem, MountOption, ReplyAttr, ReplyData, ReplyDirectory, ReplyEntry,
    ReplyWrite, Request,
};
use std::collections::HashMap;
use std::ffi::OsStr;
use std::path::Path;
use std::sync::RwLock;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::runtime::Handle;

const TTL: Duration = Duration::from_secs(1);

pub struct BastionFuseFs {
    client: BastionClient,
    share: String,
    rt: Handle,
    ino_to_path: RwLock<HashMap<u64, String>>,
}

impl BastionFuseFs {
    pub fn new(client: BastionClient, share: String, rt: Handle) -> Self {
        let mut map = HashMap::new();
        map.insert(1, "/".to_string());
        Self {
            client,
            share,
            rt,
            ino_to_path: RwLock::new(map),
        }
    }

    fn path_for(&self, ino: u64) -> Option<String> {
        self.ino_to_path.read().ok()?.get(&ino).cloned()
    }

    fn remember(&self, attr: &BastionAttr) {
        if let Ok(mut map) = self.ino_to_path.write() {
            let ino = if attr.path == "/" { 1 } else { attr.inode + 1 };
            map.insert(ino, attr.path.clone());
        }
    }

    fn to_fuse_attr(attr: &BastionAttr) -> FileAttr {
        let ino = if attr.path == "/" { 1 } else { attr.inode + 1 };
        let kind = match attr.kind {
            EntryKind::Directory => FileType::Directory,
            EntryKind::File => FileType::RegularFile,
        };
        let perm = match attr.kind {
            EntryKind::Directory => 0o755,
            EntryKind::File => 0o644,
        };
        let mtime = UNIX_EPOCH + Duration::from_secs(attr.modified_at.timestamp().max(0) as u64);
        let ctime = UNIX_EPOCH + Duration::from_secs(attr.created_at.timestamp().max(0) as u64);

        FileAttr {
            ino,
            size: attr.size,
            blocks: (attr.size + 511) / 512,
            atime: mtime,
            mtime,
            ctime,
            crtime: ctime,
            kind,
            perm,
            nlink: if attr.kind == EntryKind::Directory {
                2
            } else {
                1
            },
            uid: 1000,
            gid: 1000,
            rdev: 0,
            flags: 0,
            blksize: 4096,
        }
    }
}

impl Filesystem for BastionFuseFs {
    fn lookup(&mut self, _req: &Request<'_>, parent: u64, name: &OsStr, reply: ReplyEntry) {
        let Some(parent_path) = self.path_for(parent) else {
            reply.error(libc::ENOENT);
            return;
        };
        let name_str = name.to_string_lossy();
        let child_path = if parent_path == "/" {
            format!("/{name_str}")
        } else {
            format!("{parent_path}/{name_str}")
        };

        match self.rt.block_on(self.client.stat(&self.share, &child_path)) {
            Ok(attr) => {
                self.remember(&attr);
                reply.entry(&TTL, &Self::to_fuse_attr(&attr), 0);
            }
            Err(_) => reply.error(libc::ENOENT),
        }
    }

    fn getattr(&mut self, _req: &Request<'_>, ino: u64, reply: ReplyAttr) {
        let Some(path) = self.path_for(ino) else {
            reply.error(libc::ENOENT);
            return;
        };
        match self.rt.block_on(self.client.stat(&self.share, &path)) {
            Ok(attr) => reply.attr(&TTL, &Self::to_fuse_attr(&attr)),
            Err(_) => reply.error(libc::ENOENT),
        }
    }

    fn readdir(
        &mut self,
        _req: &Request<'_>,
        ino: u64,
        _fh: u64,
        offset: i64,
        mut reply: ReplyDirectory,
    ) {
        let Some(path) = self.path_for(ino) else {
            reply.error(libc::ENOENT);
            return;
        };
        let Ok(entries) = self.rt.block_on(self.client.readdir(&self.share, &path)) else {
            reply.error(libc::EACCES);
            return;
        };

        let mut list: Vec<(u64, FileType, String)> = vec![
            (ino, FileType::Directory, ".".into()),
            (1, FileType::Directory, "..".into()),
        ];
        for e in &entries {
            self.remember(e);
            let name = e.path.rsplit('/').next().unwrap_or(&e.path).to_string();
            let ft = match e.kind {
                EntryKind::Directory => FileType::Directory,
                EntryKind::File => FileType::RegularFile,
            };
            list.push((e.inode + 1, ft, name));
        }

        for (i, (entry_ino, ft, name)) in list.into_iter().enumerate().skip(offset as usize) {
            if reply.add(entry_ino, (i + 1) as i64, ft, name) {
                break;
            }
        }
        reply.ok();
    }

    fn read(
        &mut self,
        _req: &Request<'_>,
        ino: u64,
        _fh: u64,
        offset: i64,
        size: u32,
        _flags: i32,
        _lock_owner: Option<u64>,
        reply: ReplyData,
    ) {
        let Some(path) = self.path_for(ino) else {
            reply.error(libc::ENOENT);
            return;
        };
        match self.rt.block_on(
            self.client
                .read(&self.share, &path, offset.max(0) as u64, size),
        ) {
            Ok(data) => reply.data(&data),
            Err(_) => reply.error(libc::EACCES),
        }
    }

    fn write(
        &mut self,
        _req: &Request<'_>,
        ino: u64,
        _fh: u64,
        offset: i64,
        data: &[u8],
        _write_flags: u32,
        _flags: i32,
        _lock_owner: Option<u64>,
        reply: ReplyWrite,
    ) {
        let Some(path) = self.path_for(ino) else {
            reply.error(libc::ENOENT);
            return;
        };
        match self.rt.block_on(self.client.write_at(
            &self.share,
            &path,
            offset.max(0) as u64,
            data.to_vec(),
        )) {
            Ok((bytes, _)) => reply.written(bytes as u32),
            Err(_) => reply.error(libc::EACCES),
        }
    }
}

pub fn mount_share(client: BastionClient, share: String, mountpoint: &Path) -> std::io::Result<()> {
    let fs = BastionFuseFs::new(client, share.clone(), Handle::current());
    let options = vec![
        MountOption::FSName(format!("bastionfs:{share}")),
        MountOption::AutoUnmount,
    ];
    fuser::mount2(fs, mountpoint, &options)
}
