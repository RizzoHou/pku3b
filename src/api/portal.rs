use super::*;

impl Client {
    pub async fn portal(
        &self,
        username: &str,
        password: &str,
        otp_code: &str,
    ) -> anyhow::Result<Portal> {
        let c = &self.0.http_client;

        c.portal_login(username, password, otp_code).await?;

        Ok(Portal {
            client: self.clone(),
        })
    }

    /// 登录新版门户并获取个人身份信息（对应网页 `#/myPage`）。
    pub async fn portal_identity(
        &self,
        username: &str,
        password: &str,
        otp_code: &str,
    ) -> anyhow::Result<Identity> {
        let c = &self.0.http_client;

        c.portal2017_login(username, password, otp_code).await?;
        let raw = c.portal2017_get_basic_info().await?;

        Identity::from_raw(raw)
    }
}

/// 把空串和字面量 `"null"` 都归一化为 `None`，门户返回的缺省字段两种形式都有。
fn empty_as_none<'de, D>(de: D) -> Result<Option<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    use serde::Deserialize as _;
    let s = Option::<String>::deserialize(de)?;
    Ok(s.map(|v| v.trim().to_owned())
        .filter(|v| !v.is_empty() && v != "null"))
}

/// 个人基本信息中的核心字段（剔除身份证号、家庭住址、手机号等敏感字段）。
#[derive(Debug, Clone, Default, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BasicInfo {
    #[serde(default)]
    pub success: bool,
    #[serde(default, deserialize_with = "empty_as_none")]
    pub name: Option<String>,
    #[serde(default, deserialize_with = "empty_as_none")]
    pub student_id: Option<String>,
    #[serde(default, deserialize_with = "empty_as_none")]
    pub sex: Option<String>,
    #[serde(default, deserialize_with = "empty_as_none")]
    pub user_identity: Option<String>,
    #[serde(default, deserialize_with = "empty_as_none")]
    pub department: Option<String>,
    #[serde(default, deserialize_with = "empty_as_none")]
    pub student_type: Option<String>,
    #[serde(default, deserialize_with = "empty_as_none")]
    pub speciality: Option<String>,
    #[serde(default, deserialize_with = "empty_as_none")]
    pub direction: Option<String>,
    #[serde(default, deserialize_with = "empty_as_none")]
    pub politics: Option<String>,
    #[serde(default, deserialize_with = "empty_as_none")]
    pub ethnic: Option<String>,
    #[serde(default, deserialize_with = "empty_as_none")]
    pub native_place: Option<String>,
}

/// 个人身份信息：既保留门户返回的原始 JSON（供 `--raw` 透传），也保存解析后的核心字段。
#[derive(Debug, Clone)]
pub struct Identity {
    raw: String,
    info: BasicInfo,
}

impl Identity {
    fn from_raw(raw: String) -> anyhow::Result<Self> {
        let info: BasicInfo = serde_json::from_str(&raw)
            .context("parse identity response (login may have failed)")?;
        anyhow::ensure!(
            info.success,
            "portal returned an unsuccessful identity response"
        );
        Ok(Self { raw, info })
    }

    /// 门户返回的原始 JSON 文本（包含全部字段，含隐私信息）。
    pub fn raw(&self) -> &str {
        &self.raw
    }

    /// 解析后的核心字段。
    pub fn info(&self) -> &BasicInfo {
        &self.info
    }
}

#[derive(Debug)]
pub struct Portal {
    client: Client,
}

impl Portal {
    /// 获取个人课表
    pub async fn get_my_course_table(&self) -> anyhow::Result<String> {
        self.client
            .0
            .http_client
            .portal_my_course_table_get("", "")
            .await
    }
}
