//! Why forensicat reads nothing out of a file that pounce collected
//! (docs/unread.md): one reason for each target of pounce's lists.

use std::collections::{BTreeMap, HashMap};

use yaml_rust2::{Yaml, YamlLoader};

use crate::manifest::Manifest;

const LIST: &str = include_str!("../../pounce/targets/unread.yaml");

/// For one system: the targets by name, with the reason for what they hold
/// that is not read. None: all of it has a reader.
type Reasons = BTreeMap<String, Option<String>>;

fn list(os: &str) -> Reasons {
    let docs = YamlLoader::load_from_str(LIST).expect("a test reads it");
    let doc = &docs[0];
    let ids = |y: &Yaml| -> Vec<String> {
        y[os]
            .as_vec()
            .into_iter()
            .flatten()
            .filter_map(|i| i.as_str().map(str::to_string))
            .collect()
    };
    let read = ids(&doc["read"]).into_iter().map(|i| (i, None));
    let unread = doc["unread"].as_vec().into_iter().flatten().flat_map(|u| {
        let why = u["reason"].as_str().map(str::to_string);
        ids(u).into_iter().map(move |i| (i, why.clone()))
    });
    read.chain(unread).collect()
}

/// The reason for each file of a collection, by its path in it. A target
/// that came from a list of the responder's own has none.
pub fn reasons(m: &Manifest) -> HashMap<String, String> {
    let known = |l: &Reasons| m.targets.iter().filter(|t| l.contains_key(&t.id)).count();
    let (w, l) = (list("windows"), list("linux"));
    let list = if known(&w) >= known(&l) { w } else { l };
    m.files
        .iter()
        .filter_map(|f| Some((f.path.clone(), list.get(&f.target)?.clone()?)))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::targets::{parse_list, WINDOWS};

    #[test]
    fn every_target_is_read_or_has_a_reason() {
        const LINUX: &str = include_str!("../../pounce/targets/linux.yaml");
        for (os, text) in [("windows", WINDOWS), ("linux", LINUX)] {
            let mut all: Vec<String> = parse_list(text)
                .unwrap()
                .targets
                .into_iter()
                .map(|t| t.id)
                .collect();
            all.sort();
            let l = list(os);
            assert_eq!(l.keys().cloned().collect::<Vec<_>>(), all, "{os}");
            // under one heading only
            let times = |id: &str| -> usize {
                let head = format!("{os}:\n");
                let lists = LIST.split(&head).skip(1);
                let ids = lists.flat_map(|l| l.lines().map_while(|l| l.trim().strip_prefix("- ")));
                ids.filter(|i| *i == id).count()
            };
            for id in &all {
                assert_eq!(times(id), 1, "{os}: {id}");
            }
        }
    }
}
