use super::cmd_assignment::OutputFormat;
use super::*;
use crate::api::portal::Identity;
use crate::cli::pbar;
use crate::config;
use crate::utils;
use anyhow::Context;
use compio::buf::buf_try;
use compio::fs;
use compio::io::AsyncWriteExt;
use std::io::Write;

#[derive(clap::Args)]
pub struct CommandIdentity {
    /// 输出门户返回的原始 JSON（包含身份证号、住址等全部字段）
    #[arg(long, default_value = "false", conflicts_with = "format")]
    raw: bool,

    /// 输出格式
    #[arg(long, value_enum, default_value_t = OutputFormat::Text)]
    format: OutputFormat,

    /// 手机令牌码。当需要使用 OTP 登录，但未提供此参数时，将会从命令行交互式读取 OTP 码。
    #[arg(long, default_value = "")]
    otp_code: String,
}

/// 获取个人身份信息
pub async fn run(cmd: CommandIdentity) -> anyhow::Result<()> {
    let CommandIdentity {
        raw,
        format,
        otp_code,
    } = cmd;

    let client = build_client(true).await?;

    let sp = pbar::new_spinner();
    sp.set_message("reading config...");
    let cfg_path = utils::default_config_path();
    let cfg = config::read_cfg(&cfg_path)
        .await
        .context("read config file")?;

    sp.set_message("logging in to portal...");

    let otp_code = if client
        .portal2017_login_require_otp(&cfg.username)
        .await
        .context("check if OTP is required")?
        && otp_code.is_empty()
    {
        inquire::Text::new("请输入手机令牌（OTP）码: ").prompt()?
    } else {
        otp_code
    };

    sp.set_message("fetching identity...");

    let identity = client
        .portal_identity(&cfg.username, &cfg.password, &otp_code)
        .await
        .context("fetch identity")?;

    sp.finish_and_clear();

    let outbuf = if raw {
        let mut buf = Vec::new();
        writeln!(buf, "{}", identity.raw())?;
        buf
    } else {
        match format {
            OutputFormat::Text => render_text(&identity)?,
            OutputFormat::Json => render_json(&identity)?,
        }
    };

    buf_try!(@try fs::stdout().write_all(outbuf).await);

    Ok(())
}

fn render_text(identity: &Identity) -> anyhow::Result<Vec<u8>> {
    let info = identity.info();
    let mut buf = Vec::new();
    writeln!(buf, "{D}>{D:#} {B}个人身份信息{B:#} {D}<{D:#}\n")?;

    let fields: [(&str, &Option<String>); 11] = [
        ("姓名", &info.name),
        ("学号", &info.student_id),
        ("性别", &info.sex),
        ("身份", &info.user_identity),
        ("单位", &info.department),
        ("学生类别", &info.student_type),
        ("专业", &info.speciality),
        ("研究方向", &info.direction),
        ("政治面貌", &info.politics),
        ("民族", &info.ethnic),
        ("籍贯", &info.native_place),
    ];

    for (label, value) in fields {
        if let Some(v) = value {
            writeln!(buf, "{B}{label}{B:#}: {v}")?;
        }
    }

    Ok(buf)
}

fn render_json(identity: &Identity) -> anyhow::Result<Vec<u8>> {
    let info = identity.info();
    let value = serde_json::json!({
        "name": info.name,
        "student_id": info.student_id,
        "sex": info.sex,
        "user_identity": info.user_identity,
        "department": info.department,
        "student_type": info.student_type,
        "speciality": info.speciality,
        "direction": info.direction,
        "politics": info.politics,
        "ethnic": info.ethnic,
        "native_place": info.native_place,
    });

    let mut outbuf = serde_json::to_vec_pretty(&value).context("serialize identity as JSON")?;
    outbuf.push(b'\n');
    Ok(outbuf)
}
