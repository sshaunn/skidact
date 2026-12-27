use std::collections::{HashMap, VecDeque};

use crate::ax::WindowId;

type HandleMap<T> = HashMap<String, (u64, usize, T)>;

#[derive(Debug)]
pub(crate) struct HandleStore<T> {
    windows: VecDeque<(WindowId, HandleMap<T>)>,
}

impl<T> Default for HandleStore<T> {
    fn default() -> Self {
        Self::new()
    }
}

impl<T> HandleStore<T> {
    pub(crate) fn new() -> Self {
        Self {
            windows: VecDeque::new(),
        }
    }

    fn total_handles(&self) -> usize {
        self.windows.iter().map(|(_, t)| t.len()).sum()
    }

    fn evict_to_fit(&mut self, incoming: usize, max_handles: usize) {
        while !self.windows.is_empty() && self.total_handles() + incoming > max_handles {
            self.windows.pop_front();
        }
    }

    pub(crate) fn insert_window(
        &mut self,
        window: WindowId,
        handles: HandleMap<T>,
        max_handles: usize,
    ) {
        self.windows.retain(|(wid, _)| *wid != window);
        self.evict_to_fit(handles.len(), max_handles);
        self.windows.push_back((window, handles));
    }

    pub(crate) fn merge_window(
        &mut self,
        window: WindowId,
        new_handles: HandleMap<T>,
        max_handles: usize,
        max_per_window: usize,
    ) {
        let mut merged = if let Some(pos) = self.windows.iter().position(|(wid, _)| *wid == window)
        {
            self.windows
                .remove(pos)
                .map_or_else(HashMap::new, |(_, h)| h)
        } else {
            HashMap::new()
        };
        merged.extend(new_handles);
        while merged.len() > max_per_window {
            let Some(oldest_key) = merged
                .iter()
                .min_by_key(|(_, (epoch, seq, _))| (*epoch, *seq))
                .map(|(k, _)| k.clone())
            else {
                break;
            };
            merged.remove(&oldest_key);
        }
        self.evict_to_fit(merged.len(), max_handles);
        self.windows.push_back((window, merged));
    }

    pub(crate) fn get(&self, handle: &str) -> Option<&T> {
        self.windows
            .iter()
            .rev()
            .find_map(|(_, t)| t.get(handle))
            .map(|(_, _, v)| v)
    }

    #[cfg(feature = "test-util")]
    pub(crate) fn get_mut(&mut self, handle: &str) -> Option<&mut T> {
        self.windows
            .iter_mut()
            .rev()
            .find_map(|(_, t)| t.get_mut(handle))
            .map(|(_, _, v)| v)
    }
}
