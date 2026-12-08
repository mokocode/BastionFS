use crate::{ChunkStore, StorageError};
use async_trait::async_trait;
use bastion_crypto::EncryptedChunk;
use std::collections::{HashMap, VecDeque};
use std::sync::Mutex;

/// Bounded in-memory cache for immutable, content-addressed `EncryptedChunk` blobs.
/// Only ciphertext envelopes are cached (never plaintext), preserving Zero Trust posture.
pub struct CachedChunkStore<S: ChunkStore> {
    inner: S,
    max_entries: usize,
    cache: Mutex<CacheInner>,
}

struct CacheInner {
    map: HashMap<String, EncryptedChunk>,
    order: VecDeque<String>,
}

impl<S: ChunkStore> CachedChunkStore<S> {
    pub fn new(inner: S, max_entries: usize) -> Self {
        Self {
            inner,
            max_entries: max_entries.max(1),
            cache: Mutex::new(CacheInner {
                map: HashMap::new(),
                order: VecDeque::new(),
            }),
        }
    }

    fn insert(&self, hash: String, chunk: EncryptedChunk) {
        let mut guard = self.cache.lock().expect("chunk cache lock poisoned");
        if guard.map.contains_key(&hash) {
            return;
        }
        while guard.map.len() >= self.max_entries {
            if let Some(oldest) = guard.order.pop_front() {
                guard.map.remove(&oldest);
            } else {
                break;
            }
        }
        guard.order.push_back(hash.clone());
        guard.map.insert(hash, chunk);
    }

    fn get(&self, hash: &str) -> Option<EncryptedChunk> {
        let guard = self.cache.lock().expect("chunk cache lock poisoned");
        guard.map.get(hash).cloned()
    }
}

#[async_trait]
impl<S: ChunkStore> ChunkStore for CachedChunkStore<S> {
    async fn put_chunk(&self, chunk: &EncryptedChunk) -> Result<String, StorageError> {
        let hash = self.inner.put_chunk(chunk).await?;
        self.insert(hash.clone(), chunk.clone());
        Ok(hash)
    }

    async fn get_chunk(&self, chunk_hash: &str) -> Result<EncryptedChunk, StorageError> {
        if let Some(hit) = self.get(chunk_hash) {
            return Ok(hit);
        }
        let chunk = self.inner.get_chunk(chunk_hash).await?;
        self.insert(chunk_hash.to_string(), chunk.clone());
        Ok(chunk)
    }

    async fn exists(&self, chunk_hash: &str) -> Result<bool, StorageError> {
        if self.get(chunk_hash).is_some() {
            return Ok(true);
        }
        self.inner.exists(chunk_hash).await
    }

    async fn delete_chunk(&self, chunk_hash: &str) -> Result<bool, StorageError> {
        {
            let mut guard = self.cache.lock().expect("chunk cache lock poisoned");
            guard.map.remove(chunk_hash);
        }
        self.inner.delete_chunk(chunk_hash).await
    }

    async fn list_all_hashes(&self) -> Result<Vec<String>, StorageError> {
        self.inner.list_all_hashes().await
    }
}
