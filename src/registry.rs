//! Claim-class registry.
//!
//! The builtin class is `first-life-bandit/1`. Callers may register a
//! further class id. Registration records the id. It does not add a
//! re-fold: this crate re-folds only the builtin class.

use crate::matrix::CLAIM_CLASS;

/// Why a registry refused a class id.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RegistryError {
    /// The class id was empty.
    Empty,
    /// The class id is already in the registry.
    Duplicate,
}

impl core::fmt::Display for RegistryError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Empty => f.write_str("claim class id is empty"),
            Self::Duplicate => f.write_str("claim class id is already registered"),
        }
    }
}

impl std::error::Error for RegistryError {}

/// Known claim-class ids. The builtin class is present at construction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClaimClassRegistry {
    classes: Vec<String>,
}

impl ClaimClassRegistry {
    /// A registry that contains only `first-life-bandit/1`.
    pub fn builtin() -> Self {
        Self {
            classes: vec![CLAIM_CLASS.to_string()],
        }
    }

    /// Record a further claim class.
    ///
    /// An empty id is refused. A duplicate id is refused. A successful
    /// registration does not make the class re-foldable.
    pub fn register(&mut self, id: &str) -> Result<(), RegistryError> {
        if id.is_empty() {
            return Err(RegistryError::Empty);
        }
        if self.contains(id) {
            return Err(RegistryError::Duplicate);
        }
        self.classes.push(id.to_string());
        Ok(())
    }

    /// Whether `id` is in this registry.
    pub fn contains(&self, id: &str) -> bool {
        self.classes.iter().any(|known| known == id)
    }

    /// Whether this crate re-folds `id`.
    ///
    /// Only the builtin class is re-folded, and only when it is present.
    pub fn is_refoldable(&self, id: &str) -> bool {
        id == CLAIM_CLASS && self.contains(id)
    }

    /// How many class ids are registered.
    pub fn len(&self) -> usize {
        self.classes.len()
    }

    /// Whether the registry holds no class ids.
    pub fn is_empty(&self) -> bool {
        self.classes.is_empty()
    }
}

impl Default for ClaimClassRegistry {
    fn default() -> Self {
        Self::builtin()
    }
}
