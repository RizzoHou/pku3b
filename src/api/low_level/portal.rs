//! 校内信息门户 API

use super::LowLevelClient;

pub const PORTAL_APP_ID: &str = "portalPublicQuery";
pub const PORTAL_REDIR: &str = "https://portal.pku.edu.cn/publicQuery/ssoLogin.do";
pub const PORTAL_HOME: &str = "https://portal.pku.edu.cn/publicQuery/";
pub const PORTAL_MY_COURSE_TABLE_XNDXQ_LIST: &str =
    "https://portal.pku.edu.cn/publicQuery/ctrl/topic/myCourseTable/getXndXqList.do";
pub const PORTAL_MY_COURSE_TABLE_INFO: &str =
    "https://portal.pku.edu.cn/publicQuery/ctrl/topic/myCourseTable/getCourseInfo.do";

/// 新版门户 (`portal2017`) 是独立的 IAAA 应用，与 `publicQuery` 不共享会话。
pub const PORTAL2017_APP_ID: &str = "portal2017";
/// IAAA 注册的回调地址。注意：`login.jsp` 公布的形式是
/// `http://portal.pku.edu.cn/portal2017/login.jsp/../ssoLogin.do`，直接把它
/// 作为 `redirUrl` 传给 `oauthlogin.do` 会得到 IAAA 错误 E12（redirect URL
/// 不正确）。`ssoLogin.do` 自身会把它规范化成下面这个 https 形式，因此直接用它。
pub const PORTAL2017_REDIR: &str = "https://portal.pku.edu.cn/portal2017/ssoLogin.do";
/// 个人基本信息（姓名/学号/院系/身份等），对应前端 `#/myPage` 页面。
pub const PORTAL2017_BASIC_INFO: &str =
    "https://portal.pku.edu.cn/portal2017/account/getBasicInfo.do";

impl LowLevelClient {
    pub async fn portal_login_require_otp(&self, username: &str) -> anyhow::Result<bool> {
        let data = self.iaaa_is_mobile_authen(PORTAL_APP_ID, username).await?;
        Ok(data.authen_mode == "OTP")
    }

    /// 使用 OAuth 登录门户系统
    pub async fn portal_login(
        &self,
        username: &str,
        password: &str,
        otp_code: &str,
    ) -> anyhow::Result<()> {
        let data = self.iaaa_is_mobile_authen(PORTAL_APP_ID, username).await?;

        if data.is_no() {
            log::info!("unprotected login is allowed");
        } else {
            log::warn!("unsupported login context: {data:?}")
        }

        let token = self
            .iaaa_oauth_login(PORTAL_APP_ID, username, password, otp_code, PORTAL_REDIR)
            .await?;

        log::debug!("iaaa oauth token for portal {username}: {token}");

        // 门户的 SSO 登录 - 跟随重定向
        let _res = self
            .http_client
            .get(PORTAL_REDIR)?
            .query(&[("token", &token)])?
            .send()
            .await?;

        // 门户登录后会重定向，不检查状态码
        // 尝试访问主页验证登录是否成功
        let verify = self.http_client.get(PORTAL_HOME)?.send().await?;

        log::debug!("portal homepage status: {}", verify.status());

        // 如果返回 200 说明登录成功
        anyhow::ensure!(
            verify.status().is_success(),
            "portal login verification failed"
        );

        Ok(())
    }

    /// 新版门户登录是否需要 OTP（手机令牌）。
    pub async fn portal2017_login_require_otp(&self, username: &str) -> anyhow::Result<bool> {
        let data = self
            .iaaa_is_mobile_authen(PORTAL2017_APP_ID, username)
            .await?;
        Ok(data.authen_mode == "OTP")
    }

    /// 使用 OAuth 登录新版门户 (`portal2017`)。
    pub async fn portal2017_login(
        &self,
        username: &str,
        password: &str,
        otp_code: &str,
    ) -> anyhow::Result<()> {
        let data = self
            .iaaa_is_mobile_authen(PORTAL2017_APP_ID, username)
            .await?;

        if data.is_no() {
            log::info!("unprotected login is allowed");
        } else {
            log::warn!("unsupported login context: {data:?}")
        }

        let token = self
            .iaaa_oauth_login(
                PORTAL2017_APP_ID,
                username,
                password,
                otp_code,
                PORTAL2017_REDIR,
            )
            .await?;

        log::debug!("iaaa oauth token for portal2017 {username}: {token}");

        // 用 token 访问 ssoLogin.do 完成门户侧会话建立
        let res = self
            .http_client
            .get(PORTAL2017_REDIR)?
            .query(&[("token", &token)])?
            .send()
            .await?;

        log::debug!("portal2017 ssoLogin status: {}", res.status());

        Ok(())
    }

    /// 获取个人基本信息（原始 JSON 文本）。
    pub async fn portal2017_get_basic_info(&self) -> anyhow::Result<String> {
        let res = self.http_client.post(PORTAL2017_BASIC_INFO)?.send().await?;

        anyhow::ensure!(
            res.status().is_success(),
            "failed to fetch basic info: {}",
            res.status()
        );

        let rbody = res.text().await?;
        log::debug!("basic info response: {}", rbody);

        Ok(rbody)
    }

    /// 获取个人课表 - 学年学期列表
    pub async fn portal_my_course_table_xndxq_list(&self) -> anyhow::Result<String> {
        let res = self
            .http_client
            .get(PORTAL_MY_COURSE_TABLE_XNDXQ_LIST)?
            .send()
            .await?;

        anyhow::ensure!(
            res.status().is_success(),
            "failed to fetch xndxq list: {}",
            res.status()
        );

        let rbody = res.text().await?;
        log::debug!("xndxq list response: {}", rbody);

        Ok(rbody)
    }

    /// 获取个人课表 - 课程信息
    pub async fn portal_my_course_table_info(&self, xndxq: &str) -> anyhow::Result<String> {
        let res = self
            .http_client
            .get(PORTAL_MY_COURSE_TABLE_INFO)?
            .query(&[("xndxq", xndxq)])?
            .send()
            .await?;

        anyhow::ensure!(
            res.status().is_success(),
            "failed to fetch course info: {}",
            res.status()
        );

        let rbody = res.text().await?;
        log::debug!("course info response: {}", rbody);

        Ok(rbody)
    }

    /// 获取个人课表（使用GET请求）- 旧版，保留备用
    pub async fn portal_my_course_table_get(
        &self,
        _year: &str,
        _term: &str,
    ) -> anyhow::Result<String> {
        // 先获取学年学期列表
        let xndxq_list = self.portal_my_course_table_xndxq_list().await?;
        let xndxq_json: serde_json::Value = serde_json::from_str(&xndxq_list)?;

        // 获取当前学年学期
        let xndxq = xndxq_json
            .get("nowXnxq")
            .and_then(|n| n.get("xndxq"))
            .and_then(|x| x.as_str())
            .ok_or_else(|| anyhow::anyhow!("无法获取当前学年学期"))?;

        log::debug!("using xndxq: {}", xndxq);

        // 获取课程信息
        self.portal_my_course_table_info(xndxq).await
    }
}
