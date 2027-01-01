use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};

use crate::text::{safe_path, safe_text};

pub const FILE_NAME: &str = ".akc.toml";

#[derive(Debug)]
pub enum ProjectFileError {
    Io {
        path: PathBuf,
        error: std::io::Error,
    },
    Parse {
        path: PathBuf,
        line: usize,
        message: String,
    },
}

impl fmt::Display for ProjectFileError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io { path, error } => write!(
                f,
                "cannot read {}: {error}",
                safe_path(&path.to_string_lossy())
            ),
            Self::Parse {
                path,
                line,
                message,
            } => {
                write!(
                    f,
                    "{} line {line}: {message}",
                    safe_path(&path.to_string_lossy())
                )
            }
        }
    }
}

impl std::error::Error for ProjectFileError {}

#[derive(Debug)]
pub struct ProjectFile {
    pub path: PathBuf,
    pub project: Option<String>,
    pub env: Vec<(String, String)>,
}

pub fn find_nearest(start: &Path) -> Result<Option<ProjectFile>, ProjectFileError> {
    let mut dir = Some(start);
    while let Some(current) = dir {
        let candidate = current.join(FILE_NAME);
        if candidate.is_file() {
            return load_file(&candidate).map(Some);
        }
        dir = current.parent();
    }
    Ok(None)
}

pub fn load_file(path: &Path) -> Result<ProjectFile, ProjectFileError> {
    let text = fs::read_to_string(path).map_err(|error| ProjectFileError::Io {
        path: path.to_path_buf(),
        error,
    })?;
    parse(path, &text)
}

pub fn parse(path: &Path, text: &str) -> Result<ProjectFile, ProjectFileError> {
    let err = |line: usize, message: String| ProjectFileError::Parse {
        path: path.to_path_buf(),
        line,
        message,
    };

    let mut project = None;
    let mut env: Vec<(String, String)> = Vec::new();
    let mut in_env = false;

    for (index, raw_line) in text.lines().enumerate() {
        let line_number = index + 1;
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.starts_with('[') {
            let Some(close) = line.find(']') else {
                return Err(err(line_number, "missing ']' after section name".into()));
            };
            let section = line[1..close].trim();
            let rest = line[close + 1..].trim();
            if !rest.is_empty() && !rest.starts_with('#') {
                return Err(err(
                    line_number,
                    format!("unexpected text after section '[{}]'", safe_text(section)),
                ));
            }
            match section {
                "env" => in_env = true,
                other => {
                    return Err(err(
                        line_number,
                        format!("unknown section '[{}]'", safe_text(other)),
                    ));
                }
            }
            continue;
        }
        let Some((raw_key, raw_value)) = line.split_once('=') else {
            return Err(err(line_number, "expected key = value".into()));
        };
        let key = raw_key.trim();
        if key.is_empty() {
            return Err(err(line_number, "missing key before '='".into()));
        }
        let value = parse_quoted(raw_value.trim()).map_err(|message| err(line_number, message))?;
        if in_env {
            if !valid_env_name(key) {
                return Err(err(
                    line_number,
                    format!("invalid environment variable name '{}'", safe_text(key)),
                ));
            }
            if value.is_empty() {
                return Err(err(
                    line_number,
                    format!(
                        "secret name is empty (limit is 256 bytes) for '{}'",
                        safe_text(key)
                    ),
                ));
            }
            if value.len() > 256 {
                return Err(err(
                    line_number,
                    format!(
                        "secret name is too long (limit is 256 bytes) for '{}'",
                        safe_text(key)
                    ),
                ));
            }
            if value.chars().any(char::is_control) {
                return Err(err(
                    line_number,
                    format!("invalid secret name for '{}'", safe_text(key)),
                ));
            }
            if env.iter().any(|(existing, _)| existing == key) {
                return Err(err(
                    line_number,
                    format!("duplicate key '{}'", safe_text(key)),
                ));
            }
            env.push((key.to_owned(), value));
        } else if key == "project" {
            if project.is_some() {
                return Err(err(line_number, "duplicate key 'project'".into()));
            }
            if value.is_empty() || value.len() > 256 || value.chars().any(char::is_control) {
                return Err(err(line_number, "invalid project name".into()));
            }
            project = Some(value);
        } else {
            return Err(err(
                line_number,
                format!("unknown key '{}'", safe_text(key)),
            ));
        }
    }

    Ok(ProjectFile {
        path: path.to_path_buf(),
        project,
        env,
    })
}

fn valid_env_name(name: &str) -> bool {
    let mut chars = name.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    (first.is_ascii_alphabetic() || first == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

fn parse_quoted(input: &str) -> Result<String, String> {
    let mut chars = input.chars();
    let Some(quote) = chars.next() else {
        return Err("missing value after '='".into());
    };
    if quote != '"' && quote != '\'' {
        return Err("expected a quoted string".into());
    }
    if quote == '\'' {
        let Some(end) = input[1..].find('\'') else {
            return Err("unterminated string".into());
        };
        let rest = input[1 + end + 1..].trim();
        if !rest.is_empty() && !rest.starts_with('#') {
            return Err("unexpected text after string".into());
        }
        return Ok(input[1..1 + end].to_owned());
    }

    let mut out = String::new();
    let mut escaped = false;
    for (offset, c) in input[1..].char_indices() {
        if escaped {
            match c {
                'n' => out.push('\n'),
                'r' => out.push('\r'),
                't' => out.push('\t'),
                '"' => out.push('"'),
                '\\' => out.push('\\'),
                other => return Err(format!("unsupported escape '\\{other}'")),
            }
            escaped = false;
            continue;
        }
        match c {
            '\\' => escaped = true,
            '"' => {
                let rest = input[1 + offset + 1..].trim();
                if !rest.is_empty() && !rest.starts_with('#') {
                    return Err("unexpected text after string".into());
                }
                return Ok(out);
            }
            other => out.push(other),
        }
    }
    Err("unterminated string".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_the_documented_file() {
        let text = "project = \"default\"\n[env]\nGITHUB_TOKEN = \"GITHUB_TOKEN\" # variable = secret name\nOTHER = 'other_secret'\n";
        let parsed = parse(Path::new(".akc.toml"), text).unwrap();
        assert_eq!(parsed.project.as_deref(), Some("default"));
        assert_eq!(
            parsed.env,
            vec![
                ("GITHUB_TOKEN".to_owned(), "GITHUB_TOKEN".to_owned()),
                ("OTHER".to_owned(), "other_secret".to_owned())
            ]
        );
    }

    #[test]
    fn unknown_keys_name_file_and_line() {
        let err = parse(
            Path::new("/tmp/x/.akc.toml"),
            "project = \"default\"\n\n# a comment\nEXTRA = \"y\"\n",
        )
        .err()
        .unwrap();
        let text = err.to_string();
        assert!(text.contains(".akc.toml"), "{text}");
        assert!(text.contains("line 4"), "{text}");
        assert!(text.contains("unknown key 'EXTRA'"), "{text}");
    }

    #[test]
    fn unknown_top_level_key_and_section_are_errors_with_line() {
        let err = parse(Path::new(".akc.toml"), "\nfoo = \"bar\"\n").unwrap_err();
        let text = err.to_string();
        assert!(
            text.contains(".akc.toml") && text.contains("line 2"),
            "{text}"
        );
        let err = parse(Path::new(".akc.toml"), "[other]\n").err().unwrap();
        let text = err.to_string();
        assert!(text.contains("line 1") && text.contains("other"), "{text}");
    }

    #[test]
    fn malformed_values_and_duplicates_are_rejected() {
        for (text, needle) in [
            ("project = default\n", "quoted"),
            ("project = \"unterminated\n", "unterminated"),
            ("project = \"a\" extra\n", "unexpected text"),
            ("project = \"a\"\nproject = \"b\"\n", "duplicate"),
            ("[env]\nA = \"x\"\nA = \"y\"\n", "duplicate"),
            ("[env]\n1A = \"x\"\n", "invalid environment"),
            ("[env]\n= \"x\"\n", "missing key"),
        ] {
            let err = parse(Path::new(".akc.toml"), text).unwrap_err();
            assert!(
                err.to_string().contains(needle),
                "expected {needle:?} in {err}"
            );
        }
    }

    #[test]
    fn env_without_project_defaults_later_and_empty_file_parses() {
        let parsed = parse(Path::new(".akc.toml"), "[env]\nA = \"B\"\n").unwrap();
        assert!(parsed.project.is_none());
        assert_eq!(parsed.env.len(), 1);
        let empty = parse(Path::new(".akc.toml"), "# comment\n\n").unwrap();
        assert!(empty.project.is_none() && empty.env.is_empty());
    }
}
