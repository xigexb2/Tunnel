//! 按账号筛选并分页读取持久化的投递摘要。

use super::{Database, NotificationDelivery, Result, native_read};

pub struct DeliveryHistoryFilter<'a> {
    pub channel_id: Option<&'a str>,
    pub event_type: Option<&'a str>,
    pub status: Option<&'a str>,
    pub keyword: Option<&'a str>,
    pub keyword_codes: &'a [&'a str],
    pub page: i64,
    pub page_size: i64,
}

impl Database {
    pub async fn notification_delivery_history(
        &self,
        owner: &str,
        filter: DeliveryHistoryFilter<'_>,
    ) -> Result<(i64, Vec<NotificationDelivery>)> {
        let mut predicate = String::from(" FROM notification_deliveries WHERE owner=?");
        let mut values = vec![owner];
        for (column, value) in [
            ("channel_id", filter.channel_id),
            ("event_type", filter.event_type),
            ("status", filter.status),
        ] {
            if let Some(value) = value {
                predicate.push_str(&format!(" AND {column}=?"));
                values.push(value);
            }
        }
        let pattern = filter.keyword.map(crate::repository::keyword_pattern);
        if let Some(pattern) = pattern.as_deref() {
            let keywords = [
                "channel_name",
                "event_type",
                "status",
                "source",
                "result_code",
            ];
            predicate.push_str(" AND (");
            for (index, column) in keywords.into_iter().enumerate() {
                if index != 0 {
                    predicate.push_str(" OR ");
                }
                predicate.push_str(&format!("LOWER({column}) LIKE ? ESCAPE '!'"));
                values.push(pattern);
            }
            if !filter.keyword_codes.is_empty() {
                let placeholders = vec!["?"; filter.keyword_codes.len()].join(",");
                for column in ["event_type", "status", "source", "result_code"] {
                    predicate.push_str(&format!(" OR {column} IN ({placeholders})"));
                    values.extend_from_slice(filter.keyword_codes);
                }
            }
            predicate.push(')');
        }
        let count = format!("SELECT COUNT(*){predicate}");
        let select =
            format!("SELECT *{predicate} ORDER BY created_at DESC,id DESC LIMIT ? OFFSET ?");
        let count = self.adapt_sql(&count);
        let select = self.adapt_sql(&select);
        let offset = (filter.page - 1) * filter.page_size;
        Ok(native_read!(self, pool, {
            let mut total_query = sqlx::query_scalar::<_, i64>(sqlx::AssertSqlSafe(&*count));
            let mut items_query = sqlx::query_as(sqlx::AssertSqlSafe(&*select));
            for value in values {
                total_query = total_query.bind(value);
                items_query = items_query.bind(value);
            }
            tokio::try_join!(
                total_query.fetch_one(pool),
                items_query
                    .bind(filter.page_size)
                    .bind(offset)
                    .fetch_all(pool),
            )?
        }))
    }
}
