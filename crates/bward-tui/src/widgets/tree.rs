//! Collapsible tree widget over folders + organizations.

use std::collections::HashSet;

use bward_core::{Folder, FolderId, ItemKind, OrgId, Organization};
use ratatui::layout::Rect;
use ratatui::prelude::Frame;
use ratatui::style::{Modifier, Style};
use ratatui::widgets::{Block, Borders, List, ListItem, ListState};

use crate::keymap::Action;

/// Rows a Page Up/Down jump moves in the tree.
const PAGE: usize = 10;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NodeKind {
    All,
    /// Collapsible header for the item-type filters.
    Types,
    /// Filter to a single item kind (child of `Types`).
    Type(ItemKind),
    Vault,
    Org(OrgId),
    Folder(FolderId, Option<OrgId>),
    Trash,
}

#[derive(Debug, Clone)]
pub struct TreeNode {
    pub id: String,
    pub label: String,
    pub kind: NodeKind,
    pub depth: usize,
    pub parent: Option<String>,
    pub has_children: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ItemFilter {
    All,
    Type(ItemKind),
    Vault,
    Org(OrgId),
    Folder(FolderId),
    Trash,
}

#[derive(Debug)]
pub struct TreeWidget {
    nodes: Vec<TreeNode>,
    expanded: HashSet<String>,
    selected: usize,
}

#[derive(Debug, PartialEq, Eq)]
pub enum TreeAction {
    None,
    SelectionChanged,
}

/// Stable id fragment for a type node, so `cycle_type` can address them by id.
fn type_slug(kind: ItemKind) -> &'static str {
    match kind {
        ItemKind::Login => "login",
        ItemKind::Card => "card",
        ItemKind::Note => "note",
        ItemKind::Identity => "identity",
    }
}

impl TreeWidget {
    pub fn from_data(folders: &[Folder], orgs: &[Organization]) -> Self {
        let mut nodes = Vec::new();
        let mut expanded = HashSet::new();

        nodes.push(TreeNode {
            id: "all".into(),
            label: "All".into(),
            kind: NodeKind::All,
            depth: 0,
            parent: None,
            has_children: false,
        });

        // Item-type filters under a collapsible "Types" header.
        let types_id = "types".to_string();
        nodes.push(TreeNode {
            id: types_id.clone(),
            label: "Types".into(),
            kind: NodeKind::Types,
            depth: 0,
            parent: None,
            has_children: true,
        });
        expanded.insert(types_id.clone());
        for (kind, label) in [
            (ItemKind::Login, "Logins"),
            (ItemKind::Card, "Cards"),
            (ItemKind::Note, "Notes"),
            (ItemKind::Identity, "Identities"),
        ] {
            nodes.push(TreeNode {
                id: format!("type:{}", type_slug(kind)),
                label: format!("• {label}"),
                kind: NodeKind::Type(kind),
                depth: 1,
                parent: Some(types_id.clone()),
                has_children: false,
            });
        }

        let vault_id = "vault".to_string();
        nodes.push(TreeNode {
            id: vault_id.clone(),
            label: "My Vault".into(),
            kind: NodeKind::Vault,
            depth: 0,
            parent: None,
            has_children: false,
        });
        expanded.insert(vault_id.clone());

        let personal_folders: Vec<&Folder> = folders.iter().filter(|f| f.org.is_none()).collect();
        for f in &personal_folders {
            nodes.push(TreeNode {
                id: format!("folder:{}", f.id.0),
                label: format!("• {}", f.name),
                kind: NodeKind::Folder(f.id.clone(), None),
                depth: 1,
                parent: Some(vault_id.clone()),
                has_children: false,
            });
        }
        if !personal_folders.is_empty()
            && let Some(n) = nodes.iter_mut().find(|n| n.id == vault_id)
        {
            n.has_children = true;
        }

        for org in orgs {
            let oid = format!("org:{}", org.id.0);
            nodes.push(TreeNode {
                id: oid.clone(),
                label: org.name.clone(),
                kind: NodeKind::Org(org.id.clone()),
                depth: 0,
                parent: None,
                has_children: false,
            });
            expanded.insert(oid.clone());

            let org_folders: Vec<&Folder> = folders
                .iter()
                .filter(|f| f.org.as_ref() == Some(&org.id))
                .collect();
            for f in &org_folders {
                nodes.push(TreeNode {
                    id: format!("folder:{}", f.id.0),
                    label: format!("• {}", f.name),
                    kind: NodeKind::Folder(f.id.clone(), Some(org.id.clone())),
                    depth: 1,
                    parent: Some(oid.clone()),
                    has_children: false,
                });
            }
            if !org_folders.is_empty()
                && let Some(n) = nodes.iter_mut().find(|n| n.id == oid)
            {
                n.has_children = true;
            }
        }

        nodes.push(TreeNode {
            id: "trash".into(),
            label: "Trash".into(),
            kind: NodeKind::Trash,
            depth: 0,
            parent: None,
            has_children: false,
        });

        Self {
            nodes,
            expanded,
            selected: 0,
        }
    }

    /// Carry expansion and selection over from a previous tree after a reload.
    /// Returns false if the selected node no longer exists.
    pub fn restore_view(&mut self, old: &TreeWidget) -> bool {
        // Nodes new to this tree keep their default expansion.
        let known: HashSet<&str> = old.nodes.iter().map(|n| n.id.as_str()).collect();
        self.expanded.retain(|id| !known.contains(id.as_str()));
        self.expanded.extend(old.expanded.iter().cloned());

        let selected = old
            .visible_indices()
            .get(old.selected)
            .map(|&i| old.nodes[i].id.clone());
        let pos = self
            .visible_indices()
            .iter()
            .position(|&i| Some(&self.nodes[i].id) == selected.as_ref());
        self.selected = pos.unwrap_or(0);
        pos.is_some()
    }

    fn visible_indices(&self) -> Vec<usize> {
        let mut out = Vec::with_capacity(self.nodes.len());
        for (i, n) in self.nodes.iter().enumerate() {
            if let Some(parent_id) = &n.parent
                && !self.expanded.contains(parent_id)
            {
                continue;
            }
            out.push(i);
        }
        out
    }

    pub fn handle_action(&mut self, action: Option<Action>) -> TreeAction {
        let visible = self.visible_indices();
        if visible.is_empty() {
            return TreeAction::None;
        }
        match action {
            Some(Action::NavDown) if self.selected + 1 < visible.len() => {
                self.selected += 1;
                return TreeAction::SelectionChanged;
            }
            Some(Action::NavUp) if self.selected > 0 => {
                self.selected -= 1;
                return TreeAction::SelectionChanged;
            }
            Some(Action::PageDown) if self.selected < visible.len() - 1 => {
                let last = visible.len() - 1;
                self.selected = (self.selected + PAGE).min(last);
                return TreeAction::SelectionChanged;
            }
            Some(Action::PageUp) if self.selected > 0 => {
                self.selected = self.selected.saturating_sub(PAGE);
                return TreeAction::SelectionChanged;
            }
            Some(Action::TreeToggle) => {
                let node_idx = visible[self.selected];
                let id = self.nodes[node_idx].id.clone();
                if self.expanded.contains(&id) {
                    self.expanded.remove(&id);
                } else {
                    self.expanded.insert(id);
                }
                return TreeAction::SelectionChanged;
            }
            Some(Action::NavRight) => {
                let node_idx = visible[self.selected];
                let id = self.nodes[node_idx].id.clone();
                if !self.expanded.contains(&id) {
                    self.expanded.insert(id);
                    return TreeAction::SelectionChanged;
                }
            }
            Some(Action::NavLeft) => {
                let node_idx = visible[self.selected];
                let id = self.nodes[node_idx].id.clone();
                if self.expanded.contains(&id) {
                    self.expanded.remove(&id);
                    return TreeAction::SelectionChanged;
                } else if let Some(parent_id) = self.nodes[node_idx].parent.clone()
                    && let Some(pi) = visible.iter().position(|&i| self.nodes[i].id == parent_id)
                {
                    self.selected = pi;
                    return TreeAction::SelectionChanged;
                }
            }
            _ => {}
        }
        TreeAction::None
    }

    pub fn item_filter(&self) -> ItemFilter {
        let visible = self.visible_indices();
        if visible.is_empty() {
            return ItemFilter::All;
        }
        let node = &self.nodes[visible[self.selected]];
        match &node.kind {
            NodeKind::All => ItemFilter::All,
            // The group header acts like "all types".
            NodeKind::Types => ItemFilter::All,
            NodeKind::Type(kind) => ItemFilter::Type(*kind),
            NodeKind::Vault => ItemFilter::Vault,
            NodeKind::Org(id) => ItemFilter::Org(id.clone()),
            NodeKind::Folder(id, _) => ItemFilter::Folder(id.clone()),
            NodeKind::Trash => ItemFilter::Trash,
        }
    }

    /// Move the selection to the next item-type filter, wrapping
    /// `All → Logins → Cards → Notes → Identities → All`. Expands the Types
    /// group so the target row is reachable. Driven by the `t` keybind.
    pub fn cycle_type(&mut self) -> TreeAction {
        self.expanded.insert("types".to_string());
        let seq = [
            "all",
            "type:login",
            "type:card",
            "type:note",
            "type:identity",
        ];
        let visible = self.visible_indices();
        let cur_id = visible
            .get(self.selected)
            .map(|&i| self.nodes[i].id.as_str());
        let next_id = match cur_id.and_then(|id| seq.iter().position(|&s| s == id)) {
            Some(p) => seq[(p + 1) % seq.len()],
            // Not currently on a cycle node → start at the first concrete type.
            None => "type:login",
        };
        let visible = self.visible_indices();
        if let Some(pos) = visible.iter().position(|&i| self.nodes[i].id == next_id) {
            self.selected = pos;
            return TreeAction::SelectionChanged;
        }
        TreeAction::None
    }

    /// Update the Trash node's label with a count (or plain "Trash" when 0).
    pub fn set_trash_count(&mut self, n: usize) {
        if let Some(node) = self.nodes.iter_mut().find(|n| n.kind == NodeKind::Trash) {
            node.label = if n == 0 {
                "Trash".into()
            } else {
                format!("Trash ({n})")
            };
        }
    }

    pub fn render(&self, f: &mut Frame<'_>, area: Rect, focused: bool) {
        let visible = self.visible_indices();
        let items: Vec<ListItem> = visible
            .iter()
            .map(|&i| {
                let n = &self.nodes[i];
                let prefix = if n.has_children {
                    if self.expanded.contains(&n.id) {
                        "▾ "
                    } else {
                        "▸ "
                    }
                } else {
                    "  "
                };
                let indent = "  ".repeat(n.depth);
                ListItem::new(format!("{indent}{prefix}{}", n.label))
            })
            .collect();

        let title = if focused { "Tree*" } else { "Tree" };
        let list = List::new(items)
            .block(Block::default().borders(Borders::ALL).title(title))
            .highlight_style(Style::default().add_modifier(Modifier::REVERSED));

        let mut state = ListState::default();
        state.select(Some(self.selected));
        f.render_stateful_widget(list, area, &mut state);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn folder(id: &str, name: &str, org: Option<&str>) -> Folder {
        Folder {
            id: FolderId(id.into()),
            name: name.into(),
            org: org.map(|o| OrgId(o.into())),
        }
    }

    fn org(id: &str, name: &str) -> Organization {
        Organization {
            id: OrgId(id.into()),
            name: name.into(),
        }
    }

    #[test]
    fn builds_default_roots() {
        let t = TreeWidget::from_data(&[], &[]);
        assert!(t.nodes.iter().any(|n| n.kind == NodeKind::All));
        assert!(t.nodes.iter().any(|n| n.kind == NodeKind::Vault));
    }

    #[test]
    fn personal_folders_under_vault() {
        let folders = vec![folder("f1", "Email", None), folder("f2", "Social", None)];
        let t = TreeWidget::from_data(&folders, &[]);
        let f1 = t
            .nodes
            .iter()
            .find(|n| matches!(&n.kind, NodeKind::Folder(id, _) if id.0 == "f1"))
            .unwrap();
        assert_eq!(f1.parent.as_deref(), Some("vault"));
    }

    #[test]
    fn org_folders_under_org() {
        let folders = vec![folder("f1", "Shared", Some("o1"))];
        let orgs = vec![org("o1", "Acme")];
        let t = TreeWidget::from_data(&folders, &orgs);
        let f1 = t
            .nodes
            .iter()
            .find(|n| matches!(&n.kind, NodeKind::Folder(id, _) if id.0 == "f1"))
            .unwrap();
        assert_eq!(f1.parent.as_deref(), Some("org:o1"));
    }

    #[test]
    fn item_filter_default_is_all() {
        let t = TreeWidget::from_data(&[], &[]);
        assert_eq!(t.item_filter(), ItemFilter::All);
    }

    use crate::keymap::{Context, KeybindMode, Keymap};
    use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};

    /// Drive a key through the vim keymap (as the live app does) into the tree.
    fn press(t: &mut TreeWidget, c: char) {
        let km = Keymap::new(KeybindMode::Vim);
        let key = KeyEvent::new(KeyCode::Char(c), KeyModifiers::NONE);
        t.handle_action(km.action(Context::Tree, key));
    }

    /// Navigate `j` until `item_filter()` satisfies `pred` (bounded so layout
    /// changes don't make these tests brittle).
    fn nav_until(t: &mut TreeWidget, pred: impl Fn(&ItemFilter) -> bool) {
        for _ in 0..t.visible_indices().len() {
            if pred(&t.item_filter()) {
                return;
            }
            press(t, 'j');
        }
    }

    #[test]
    fn item_filter_for_vault_node() {
        let mut t = TreeWidget::from_data(&[], &[]);
        nav_until(&mut t, |f| *f == ItemFilter::Vault);
        assert_eq!(t.item_filter(), ItemFilter::Vault);
    }

    #[test]
    fn collapse_then_left_moves_to_parent() {
        let folders = vec![folder("f1", "Email", None)];
        let mut t = TreeWidget::from_data(&folders, &[]);
        nav_until(&mut t, |f| matches!(f, ItemFilter::Folder(_)));
        assert!(matches!(t.item_filter(), ItemFilter::Folder(_)));
        press(&mut t, 'h');
        assert_eq!(t.item_filter(), ItemFilter::Vault);
    }

    #[test]
    fn types_group_and_children_present() {
        let t = TreeWidget::from_data(&[], &[]);
        assert!(t.nodes.iter().any(|n| n.kind == NodeKind::Types));
        for k in [
            ItemKind::Login,
            ItemKind::Card,
            ItemKind::Note,
            ItemKind::Identity,
        ] {
            assert!(t.nodes.iter().any(|n| n.kind == NodeKind::Type(k)));
        }
    }

    #[test]
    fn cycle_type_walks_all_then_each_kind_and_wraps() {
        let mut t = TreeWidget::from_data(&[], &[]);
        assert_eq!(t.item_filter(), ItemFilter::All);
        t.cycle_type();
        assert_eq!(t.item_filter(), ItemFilter::Type(ItemKind::Login));
        t.cycle_type();
        assert_eq!(t.item_filter(), ItemFilter::Type(ItemKind::Card));
        t.cycle_type();
        assert_eq!(t.item_filter(), ItemFilter::Type(ItemKind::Note));
        t.cycle_type();
        assert_eq!(t.item_filter(), ItemFilter::Type(ItemKind::Identity));
        t.cycle_type();
        assert_eq!(t.item_filter(), ItemFilter::All);
    }

    #[test]
    fn cycle_type_expands_collapsed_types_group() {
        let mut t = TreeWidget::from_data(&[], &[]);
        t.expanded.remove("types");
        t.cycle_type();
        assert_eq!(t.item_filter(), ItemFilter::Type(ItemKind::Login));
    }

    #[test]
    fn trash_node_present_and_filters_to_trash() {
        let mut t = TreeWidget::from_data(&[], &[]);
        let visible = t.visible_indices().len();
        for _ in 0..visible {
            press(&mut t, 'j');
        }
        assert_eq!(t.item_filter(), ItemFilter::Trash);
    }

    #[test]
    fn set_trash_count_updates_label() {
        let mut t = TreeWidget::from_data(&[], &[]);
        t.set_trash_count(3);
        assert!(
            t.nodes
                .iter()
                .any(|n| n.kind == NodeKind::Trash && n.label.contains('3'))
        );
        t.set_trash_count(0);
        assert!(
            t.nodes
                .iter()
                .any(|n| n.kind == NodeKind::Trash && n.label == "Trash")
        );
    }
}
