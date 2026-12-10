use std::sync::Arc;

use crate::native::mail::{
    self, Address, Attachment, MAIL_CLOSE, MAIL_CONNECT, MAIL_RENDER_HTML, MAIL_RENDER_TEXT,
    MAIL_SEND, MailErr, Message,
};
use crate::vm::exec_cold::err_msg;
use crate::vm::value::{
    ListStorage, MapKey, MapVal, Obj, OrderedMap, SCHEMA_MAIL_ADDRESS, SCHEMA_MAIL_ATTACHMENT,
    SCHEMA_MAIL_CLIENT, SCHEMA_MAIL_MESSAGE, StructData,
};
use crate::vm::{RuntimeError, Vm};

impl Vm {
    fn mail_client_id(&self, o_base: usize, reg: u16) -> Result<u64, RuntimeError> {
        let obj = self.objs[o_base + reg as usize].resolved();
        let Obj::Record(rec) = obj else {
            return Err(err_msg("Expected mail.Client"));
        };
        if rec.schema_id != SCHEMA_MAIL_CLIENT {
            return Err(err_msg("Expected mail.Client"));
        }
        Ok(rec.get_scalar(0))
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn exec_mail_op(
        &mut self,
        o_base: usize,
        aux: u8,
        a: u16,
        b: u16,
        c: u16,
    ) -> Result<(), RuntimeError> {
        match aux {
            MAIL_CONNECT => {
                let url = self.sys_str(o_base, b, "mail.connect()")?;
                let default_from = match self.objs[o_base + c as usize].resolved() {
                    Obj::Empty => None,
                    obj => Some(extract_address(obj)?),
                };
                self.objs[o_base + a as usize] = match mail::mail_connect_policy(url.as_str()) {
                    Err(err) => err.into_obj(),
                    Ok((host, port, ca_file)) => {
                        let net_check = self
                            .host
                            .permissions
                            .check_any_net()
                            .and_then(|_| self.host.permissions.check_net(&host, port));
                        let ca_check = match &ca_file {
                            Some(path) => self.host.permissions.check_read(std::path::Path::new(path)),
                            None => Ok(()),
                        };
                        if let Err(reason) = net_check.and(ca_check) {
                            mail::make_mail_error("permission_denied", reason, "connect", 0)
                        } else {
                            match mail::connect_client(url.as_str(), default_from) {
                                Ok(id) => mail::make_mail_client(id),
                                Err(err) => err.into_obj(),
                            }
                        }
                    }
                };
            }
            MAIL_SEND => {
                let id = self.mail_client_id(o_base, b)?;
                let message = extract_message(self.objs[o_base + c as usize].resolved())?;
                self.objs[o_base + a as usize] = match mail::send_with_client(id, &message) {
                    Ok(()) => Obj::Empty,
                    Err(err) => err.into_obj(),
                };
            }
            MAIL_CLOSE => {
                let id = self.mail_client_id(o_base, b)?;
                mail::close_client(id);
            }
            MAIL_RENDER_HTML | MAIL_RENDER_TEXT => {
                let template = self.sys_str(o_base, b, "mail.render()")?;
                let map = match self.objs[o_base + c as usize].resolved() {
                    Obj::Map(map) => Arc::clone(map),
                    _ => return Err(err_msg("Expected Map<String, String> in mail.render()")),
                };
                validate_string_map(&map)?;
                let html = aux == MAIL_RENDER_HTML;
                self.objs[o_base + a as usize] =
                    match crate::native::mail_template::render(template.as_str(), &map, html) {
                        Ok(value) => Obj::str(value),
                        Err(message) => {
                            MailErr::new("invalid_message", message, "template", 0).into_obj()
                        }
                    };
            }
            _ => return Err(err_msg("Unknown EXT_MAIL_OP sub-op")),
        }
        Ok(())
    }
}

fn record<'a>(obj: &'a Obj, schema: u32, ctx: &str) -> Result<&'a StructData, RuntimeError> {
    let Obj::Record(rec) = obj.resolved() else {
        return Err(err_msg(&format!("Expected {} record", ctx)));
    };
    if rec.schema_id != schema {
        return Err(err_msg(&format!("Expected {} record", ctx)));
    }
    Ok(rec)
}

fn string_field(rec: &StructData, index: usize, ctx: &str) -> Result<String, RuntimeError> {
    match rec.get_obj(index).resolved() {
        Obj::Str(s) => Ok(s.as_str().to_string()),
        _ => Err(err_msg(&format!(
            "Expected String field {} in {}",
            index, ctx
        ))),
    }
}

fn optional_string_field(
    rec: &StructData,
    index: usize,
    ctx: &str,
) -> Result<Option<String>, RuntimeError> {
    match rec.get_obj(index).resolved() {
        Obj::Empty => Ok(None),
        Obj::Str(s) => Ok(Some(s.as_str().to_string())),
        _ => Err(err_msg(&format!(
            "Expected optional String field {} in {}",
            index, ctx
        ))),
    }
}

fn extract_address(obj: &Obj) -> Result<Address, RuntimeError> {
    let rec = record(obj, SCHEMA_MAIL_ADDRESS, "mail.Address")?;
    Ok(Address {
        email: string_field(rec, 0, "mail.Address")?,
        name: optional_string_field(rec, 1, "mail.Address")?,
    })
}

fn extract_address_list(obj: &Obj, ctx: &str) -> Result<Vec<Address>, RuntimeError> {
    match obj.resolved() {
        Obj::Empty => Ok(Vec::new()),
        Obj::List(ListStorage::Obj(items)) => items.iter().map(extract_address).collect(),
        _ => Err(err_msg(&format!("Expected [mail.Address] in {}", ctx))),
    }
}

fn extract_attachment(obj: &Obj) -> Result<Attachment, RuntimeError> {
    let rec = record(obj, SCHEMA_MAIL_ATTACHMENT, "mail.Attachment")?;
    let data = match rec.get_obj(2).resolved() {
        Obj::Bytes(bytes) => bytes.as_ref().clone(),
        _ => return Err(err_msg("Expected Bytes in mail.Attachment.data")),
    };
    Ok(Attachment {
        filename: string_field(rec, 0, "mail.Attachment")?,
        content_type: string_field(rec, 1, "mail.Attachment")?,
        data,
        content_id: optional_string_field(rec, 3, "mail.Attachment")?,
    })
}

fn extract_attachments(obj: &Obj) -> Result<Vec<Attachment>, RuntimeError> {
    match obj.resolved() {
        Obj::Empty => Ok(Vec::new()),
        Obj::List(ListStorage::Obj(items)) => items.iter().map(extract_attachment).collect(),
        _ => Err(err_msg(
            "Expected [mail.Attachment] in mail.Message.attachments",
        )),
    }
}

fn extract_message(obj: &Obj) -> Result<Message, RuntimeError> {
    let rec = record(obj, SCHEMA_MAIL_MESSAGE, "mail.Message")?;
    let from = match rec.get_obj(0).resolved() {
        Obj::Empty => None,
        value => Some(extract_address(value)?),
    };
    let to = extract_address_list(rec.get_obj(1), "mail.Message.to")?;
    let cc = extract_address_list(rec.get_obj(2), "mail.Message.cc")?;
    let bcc = extract_address_list(rec.get_obj(3), "mail.Message.bcc")?;
    let reply_to = extract_address_list(rec.get_obj(4), "mail.Message.reply_to")?;
    Ok(Message {
        from,
        to,
        cc,
        bcc,
        reply_to,
        subject: string_field(rec, 5, "mail.Message")?,
        text: optional_string_field(rec, 6, "mail.Message")?,
        html: optional_string_field(rec, 7, "mail.Message")?,
        attachments: extract_attachments(rec.get_obj(8))?,
    })
}

fn validate_string_map(map: &OrderedMap) -> Result<(), RuntimeError> {
    for (key, value) in map.entries() {
        if !matches!(key, MapKey::Str(_)) || !matches!(value, MapVal::Obj(Obj::Str(_))) {
            return Err(err_msg("mail template values must be Map<String, String>"));
        }
    }
    Ok(())
}
