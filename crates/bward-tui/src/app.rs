//! TUI state: Screen enum + MainState.

use std::time::Instant;

use bward_core::VaultItemSummary;
use crossterm::event::{KeyCode, KeyEvent};

use crate::screens::{agent_died, confirm, kind_picker, login, mfa, setup, unlock};
use crate::widgets::{DetailState, FormState, ItemFilter, TextInput, Toast, TreeWidget};

/// Inline master-password prompt shown over the main screen when revealing or
/// copying an item flagged for reprompt.
#[derive(Debug)]
pub struct RepromptPrompt {
    pub input: TextInput,
    pub error: Option<String>,
}

impl Default for RepromptPrompt {
    fn default() -> Self {
        Self {
            input: TextInput::new(true),
            error: None,
        }
    }
}

impl RepromptPrompt {
    pub fn new() -> Self {
        Self::default()
    }
}

// One `Screen` exists at a time (the app's current state), so the size
// disparity between variants costs nothing — boxing would just add a
// per-transition allocation.
#[allow(clippy::large_enum_variant)]
#[derive(Debug)]
pub enum Screen {
    Setup(setup::SetupState),
    Login(login::LoginState),
    Mfa(mfa::MfaState),
    Unlock(unlock::UnlockState),
    Main(MainState),
    AgentDied(agent_died::AgentDiedState),
    KindPicker(kind_picker::KindPickerState),
    Form(Box<FormState>),
    Confirm(confirm::ConfirmState),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Pane {
    Tree,
    List,
    Detail,
    Search,
}

#[derive(Debug)]
pub struct MainState {
    pub all_items: Vec<VaultItemSummary>,
    pub tree: TreeWidget,
    pub list_selected: usize,
    pub search: String,
    pub search_cursor: usize,
    pub focus: Pane,
    pub detail: DetailState,
    pub status: Option<String>,
    pub toast: Option<Toast>,
    pub last_tick: Option<Instant>,
    /// Active master-password reprompt, if any. While set, it captures keys.
    pub reprompt: Option<RepromptPrompt>,
    /// Agent's vault version these items were loaded at.
    pub vault_version: u64,
}

impl MainState {
    pub fn new(items: Vec<VaultItemSummary>, tree: TreeWidget) -> Self {
        Self {
            all_items: items,
            tree,
            list_selected: 0,
            search: String::new(),
            search_cursor: 0,
            focus: Pane::List,
            detail: DetailState::default(),
            status: None,
            toast: None,
            last_tick: None,
            reprompt: None,
            vault_version: 0,
        }
    }

    /// Swap in freshly loaded data, keeping the user's place: filter, search,
    /// focus and selected item. Fetched secrets are dropped, as they may be the
    /// old values.
    pub fn replace_data(&mut self, fresh: MainState) {
        let selected = self.selected_item().map(|i| i.id.clone());
        let mut tree = fresh.tree;
        tree.restore_view(&self.tree);
        self.tree = tree;
        self.all_items = fresh.all_items;
        self.vault_version = fresh.vault_version;

        let items = self.filtered();
        let last = items.len().saturating_sub(1);
        let pos = items.iter().position(|i| Some(&i.id) == selected.as_ref());
        let field = match pos {
            Some(p) => crate::widgets::detail::copyable_fields(items[p])
                .len()
                .saturating_sub(1)
                .min(self.detail.selected),
            None => 0,
        };
        self.list_selected = pos.unwrap_or(self.list_selected.min(last));
        self.detail = DetailState {
            selected: field,
            ..DetailState::default()
        };
    }

    /// Items matching the current sidebar filter (folder/org/type/trash) and
    /// search query (alphabetical).
    pub fn filtered(&self) -> Vec<&VaultItemSummary> {
        let filter = self.tree.item_filter();
        let mut matches: Vec<&VaultItemSummary> = self
            .all_items
            .iter()
            .filter(|i| pass_tree_filter(i, &filter))
            .filter(|i| pass_search(i, &self.search))
            .collect();
        matches.sort_by_key(|a| a.name.to_lowercase());
        matches
    }

    pub fn selected_item(&self) -> Option<&VaultItemSummary> {
        self.filtered().get(self.list_selected).copied()
    }

    pub fn move_up(&mut self) {
        if self.list_selected > 0 {
            self.list_selected -= 1;
        }
    }

    pub fn move_down(&mut self) {
        let n = self.filtered().len();
        if self.list_selected + 1 < n {
            self.list_selected += 1;
        }
    }

    /// Number of items a Page Up/Down jump moves.
    pub const PAGE: usize = 10;

    pub fn page_up(&mut self) {
        self.list_selected = self.list_selected.saturating_sub(Self::PAGE);
    }

    pub fn page_down(&mut self) {
        let n = self.filtered().len();
        if n > 0 {
            self.list_selected = (self.list_selected + Self::PAGE).min(n - 1);
        }
    }

    /// Move the detail-pane field cursor, clamped to the item's copyable fields.
    pub fn detail_down(&mut self) {
        let n = self
            .selected_item()
            .map(|i| crate::widgets::detail::copyable_fields(i).len())
            .unwrap_or(0);
        if n > 0 && self.detail.selected + 1 < n {
            self.detail.selected += 1;
        }
    }

    pub fn detail_up(&mut self) {
        self.detail.selected = self.detail.selected.saturating_sub(1);
    }

    pub fn clear_expired_toast(&mut self) {
        if let Some(t) = &self.toast
            && t.is_expired()
        {
            self.toast = None;
        }
    }

    pub fn cycle_focus(&mut self) {
        // Tab rotates sidebar → table → detail. Search isn't in the rotation —
        // it's entered with `/` — but Tab from search still exits to the tree.
        self.focus = match self.focus {
            Pane::Tree => Pane::List,
            Pane::List => Pane::Detail,
            Pane::Detail => Pane::Tree,
            Pane::Search => Pane::Tree,
        };
    }
}

fn pass_tree_filter(item: &VaultItemSummary, filter: &ItemFilter) -> bool {
    match filter {
        ItemFilter::Trash => item.deleted,
        ItemFilter::All => !item.deleted,
        ItemFilter::Type(kind) => !item.deleted && item.kind == *kind,
        ItemFilter::Vault => !item.deleted && item.org.is_none(),
        ItemFilter::Org(id) => !item.deleted && item.org.as_ref() == Some(id),
        ItemFilter::Folder(id) => !item.deleted && item.folder.as_ref() == Some(id),
    }
}

fn pass_search(item: &VaultItemSummary, query: &str) -> bool {
    if query.is_empty() {
        return true;
    }
    let q = query.to_lowercase();
    item.name.to_lowercase().contains(&q)
        || item
            .username
            .as_deref()
            .map(|s| s.to_lowercase().contains(&q))
            .unwrap_or(false)
        || item
            .uri_host
            .as_deref()
            .map(|s| s.to_lowercase().contains(&q))
            .unwrap_or(false)
}

#[derive(Debug, PartialEq, Eq)]
pub enum SearchAction {
    None,
    Filter,
    Done,
}

pub fn handle_search_key(state: &mut MainState, key: KeyEvent) -> SearchAction {
    match key.code {
        KeyCode::Esc => {
            state.search.clear();
            state.search_cursor = 0;
            state.focus = Pane::List;
            SearchAction::Done
        }
        KeyCode::Enter => {
            state.focus = Pane::List;
            SearchAction::Done
        }
        KeyCode::Char(c) => {
            state.search.insert(state.search_cursor, c);
            state.search_cursor += c.len_utf8();
            state.list_selected = 0;
            state.detail = DetailState::default();
            SearchAction::Filter
        }
        KeyCode::Backspace => {
            if state.search_cursor > 0 {
                let prev = state.search[..state.search_cursor]
                    .chars()
                    .last()
                    .map(|c| c.len_utf8())
                    .unwrap_or(0);
                state.search_cursor -= prev;
                state
                    .search
                    .replace_range(state.search_cursor..state.search_cursor + prev, "");
                state.list_selected = 0;
                state.detail = DetailState::default();
            }
            SearchAction::Filter
        }
        _ => SearchAction::None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bward_core::{ItemId, ItemKind};

    fn fake(id: &str, name: &str, org: Option<&str>) -> VaultItemSummary {
        VaultItemSummary {
            id: ItemId::new(id),
            name: name.into(),
            username: None,
            uri_host: None,
            uri_hosts: vec![],
            kind: ItemKind::Login,
            folder: None,
            org: org.map(|o| bward_core::OrgId(o.into())),
            has_totp: false,
            has_notes: false,
            custom_fields: vec![],
            reprompt: false,
            favorite: false,
            deleted: false,
        }
    }

    #[test]
    fn replace_data_keeps_place_and_drops_old_secrets() {
        use crate::widgets::FieldKey;
        let tree = || TreeWidget::from_data(&[], &[]);
        let mut s = MainState::new(
            vec![fake("b", "Bank", None), fake("m", "Mail", None)],
            tree(),
        );
        s.list_selected = 1;
        s.search = "a".into();
        s.detail
            .cached_secrets
            .insert(FieldKey::Password, zeroize::Zeroizing::new("old".into()));
        s.detail.revealed.insert(FieldKey::Password);

        let mut fresh = MainState::new(
            vec![
                fake("a", "Amazon", None),
                fake("b", "Bank", None),
                fake("m", "Mail", None),
            ],
            tree(),
        );
        fresh.vault_version = 7;
        s.replace_data(fresh);

        assert_eq!(s.selected_item().unwrap().id, ItemId::new("m"));
        assert_eq!(s.search, "a");
        assert_eq!(s.vault_version, 7);
        assert!(s.detail.cached_secrets.is_empty());
        assert!(s.detail.revealed.is_empty());

        // Selected item deleted elsewhere: selection stays in range.
        s.replace_data(MainState::new(vec![fake("b", "Bank", None)], tree()));
        assert_eq!(s.selected_item().unwrap().id, ItemId::new("b"));
    }

    #[test]
    fn search_filters_by_name_substring_case_insensitive() {
        let items = vec![
            fake("1", "Google", None),
            fake("2", "github", None),
            fake("3", "Other", None),
        ];
        let mut s = MainState::new(items, TreeWidget::from_data(&[], &[]));
        s.search = "git".into();
        let r = s.filtered();
        assert_eq!(r.len(), 1);
        assert_eq!(r[0].name, "github");
    }

    #[test]
    fn alphabetical_sort_by_name() {
        let items = vec![
            fake("1", "Zoo", None),
            fake("2", "Apple", None),
            fake("3", "mango", None),
        ];
        let s = MainState::new(items, TreeWidget::from_data(&[], &[]));
        let r = s.filtered();
        assert_eq!(r[0].name, "Apple");
        assert_eq!(r[1].name, "mango");
        assert_eq!(r[2].name, "Zoo");
    }

    #[test]
    fn move_down_clamped() {
        let items = vec![fake("1", "a", None), fake("2", "b", None)];
        let mut s = MainState::new(items, TreeWidget::from_data(&[], &[]));
        s.move_down();
        s.move_down();
        assert_eq!(s.list_selected, 1);
    }

    #[test]
    fn page_down_then_up_jumps_and_clamps() {
        let items: Vec<_> = (0..25)
            .map(|i| fake(&i.to_string(), &format!("item{i:02}"), None))
            .collect();
        let mut s = MainState::new(items, TreeWidget::from_data(&[], &[]));
        s.page_down();
        assert_eq!(s.list_selected, MainState::PAGE); // 10
        s.page_down();
        assert_eq!(s.list_selected, 2 * MainState::PAGE); // 20
        s.page_down();
        assert_eq!(s.list_selected, 24); // clamped to last (25 items)
        s.page_up();
        assert_eq!(s.list_selected, 24 - MainState::PAGE); // 14
        s.page_up();
        s.page_up();
        assert_eq!(s.list_selected, 0); // saturates at 0
    }

    fn fake_del(id: &str, name: &str, deleted: bool) -> VaultItemSummary {
        let mut s = fake(id, name, None);
        s.deleted = deleted;
        s
    }

    #[test]
    fn live_views_hide_deleted_items() {
        let items = vec![fake_del("1", "Live", false), fake_del("2", "Trashed", true)];
        let s = MainState::new(items, TreeWidget::from_data(&[], &[]));
        let names: Vec<&str> = s.filtered().iter().map(|i| i.name.as_str()).collect();
        assert_eq!(names, vec!["Live"]);
    }

    #[test]
    fn trash_filter_shows_only_deleted() {
        let items = vec![fake_del("1", "Live", false), fake_del("2", "Trashed", true)];
        let s = MainState::new(items, TreeWidget::from_data(&[], &[]));
        let only_trash: Vec<&VaultItemSummary> = s
            .all_items
            .iter()
            .filter(|i| pass_tree_filter(i, &ItemFilter::Trash))
            .collect();
        assert_eq!(only_trash.len(), 1);
        assert_eq!(only_trash[0].name, "Trashed");
    }

    fn fake_kind(id: &str, name: &str, kind: ItemKind) -> VaultItemSummary {
        let mut s = fake(id, name, None);
        s.kind = kind;
        s
    }

    #[test]
    fn type_filter_keeps_only_matching_kind() {
        let card = fake_kind("2", "Visa", ItemKind::Card);
        let login = fake_kind("1", "Gmail", ItemKind::Login);
        assert!(pass_tree_filter(&card, &ItemFilter::Type(ItemKind::Card)));
        assert!(!pass_tree_filter(&login, &ItemFilter::Type(ItemKind::Card)));
    }

    #[test]
    fn type_filter_excludes_trashed_items() {
        let mut trashed = fake_kind("1", "Old card", ItemKind::Card);
        trashed.deleted = true;
        assert!(!pass_tree_filter(
            &trashed,
            &ItemFilter::Type(ItemKind::Card)
        ));
    }

    #[test]
    fn filtered_respects_type_selection_via_tree() {
        let items = vec![
            fake_kind("1", "Gmail", ItemKind::Login),
            fake_kind("2", "Visa", ItemKind::Card),
            fake_kind("3", "Recovery", ItemKind::Note),
        ];
        let mut s = MainState::new(items, TreeWidget::from_data(&[], &[]));
        assert_eq!(s.filtered().len(), 3);
        // `t` cycles the sidebar to Logins.
        s.tree.cycle_type();
        let r = s.filtered();
        assert_eq!(r.len(), 1);
        assert_eq!(r[0].name, "Gmail");
    }

    #[test]
    fn tab_cycles_tree_list_detail_skipping_search() {
        let mut s = MainState::new(vec![], TreeWidget::from_data(&[], &[]));
        s.focus = Pane::Tree;
        s.cycle_focus();
        assert_eq!(s.focus, Pane::List);
        s.cycle_focus();
        assert_eq!(s.focus, Pane::Detail);
        s.cycle_focus();
        assert_eq!(s.focus, Pane::Tree); // wraps without touching Search
    }

    #[test]
    fn tab_from_search_returns_to_tree() {
        let mut s = MainState::new(vec![], TreeWidget::from_data(&[], &[]));
        s.focus = Pane::Search;
        s.cycle_focus();
        assert_eq!(s.focus, Pane::Tree);
    }
}
