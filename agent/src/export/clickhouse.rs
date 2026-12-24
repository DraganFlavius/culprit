// SPDX-License-Identifier: Apache-2.0
//! Rows for the tables in `deploy/clickhouse.sql`. Each batch carries a fixed
//! token, so a retry cannot insert twice.

use anyhow::Result;
use reqwest::blocking::{Client, RequestBuilder, Response};
use serde::Serialize;

use super::{rows, said, Answer, Batch, Target};
use crate::{alerts::Change, analyze::Report, config};

const WINDOWS: &str = "windows";
const FUNCTIONS: &str = "functions";

pub struct ClickHouse {
    cfg: config::ClickHouse,
    password: String,
}

impl ClickHouse {
    pub fn new(cfg: config::ClickHouse) -> Self {
        let password = std::env::var("CLICKHOUSE_PASSWORD").unwrap_or_default();
        Self { cfg, password }
    }
}

fn batch<T: Serialize>(kind: &'static str, rows: &[T]) -> Result<Batch> {
    let mut body = Vec::new();
    for row in rows {
        serde_json::to_writer(&mut body, row)?;
        body.push(b'\n');
    }
    Ok(Batch {
        kind,
        rows: rows.len(),
        body,
    })
}

impl Target for ClickHouse {
    fn batches(&self, r: &Report, _: &[Change], node: &str) -> Result<Vec<Batch>> {
        let mut all = vec![batch(WINDOWS, &rows::windows(r, node))?];
        if self.cfg.functions_table.is_some() {
            all.push(batch(FUNCTIONS, &rows::functions(r, node))?);
        }
        Ok(all)
    }

    fn request(&self, http: &Client, kind: &str, token: &str) -> Option<RequestBuilder> {
        let table = match kind {
            FUNCTIONS => self.cfg.functions_table.as_ref()?,
            _ => &self.cfg.table,
        };
        let query = format!("INSERT INTO {table} FORMAT JSONEachRow");
        let r = http
            .post(&self.cfg.url)
            .query(&[
                ("query", query.as_str()),
                ("insert_deduplication_token", token),
            ])
            .header("X-ClickHouse-User", &self.cfg.user)
            .header("X-ClickHouse-Key", &self.password);
        Some(r)
    }

    /// Whatever is wrong, a person can put it right, and then the rows are wanted.
    fn answer(&self, r: Response) -> Answer {
        if r.status().is_success() {
            Answer::Taken
        } else {
            Answer::Later(said(r))
        }
    }
}
