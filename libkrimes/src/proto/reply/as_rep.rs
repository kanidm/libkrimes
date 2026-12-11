use crate::asn1::enc_kdc_rep_part::EncKdcRepPart;
use crate::asn1::last_req::LastReqItem;
use crate::proto::reply::KerberosReply;
use crate::proto::{
    AuthenticationTimeBound, DerivedKey, EncTicket, EncryptedData, KdcEncryptionKey, KdcPrimaryKey,
    KerberosTime, KeyType, KrbError, LastRequestItem, Name, PreauthData, SessionKey, TicketFlags,
    TicketParams, TicketReplyParams,
};
use std::time::SystemTime;
use tracing::trace;

#[derive(Debug)]
pub struct AuthenticationReply {
    pub name: Name,
    pub enc_part: EncryptedData,
    pub(crate) pa_data: Option<PreauthData>,
    pub ticket: EncTicket,
}

pub struct AuthenticationReplyBuilder {
    pub(crate) client: Name,
    pub(crate) server: Name,
    pub(crate) nonce: i32,
    pub(crate) time_bounds: AuthenticationTimeBound,
    pub(crate) flags: TicketFlags,
}

impl AuthenticationReplyBuilder {
    // TODO: Should this take auth_req as a whole?
    pub fn new(
        client: Name,
        server: Name,
        time_bounds: AuthenticationTimeBound,
        nonce: i32,
    ) -> Self {
        let mut flags = TicketFlags::none();
        if time_bounds.renew_until().is_some() {
            flags |= TicketFlags::Renewable;
        }

        Self {
            client,
            server,
            nonce,
            time_bounds,
            flags,
        }
    }

    pub fn build(
        self,
        user_key: &DerivedKey,
        primary_key: &KdcPrimaryKey,
    ) -> Result<KerberosReply, KrbError> {
        // Build and encrypt the reply.

        // Make a new session key based on the derived key type.
        let key_type = KeyType::from(user_key);
        let session_key = SessionKey::from(key_type);

        let ticket_params = TicketParams {
            session_key,
            flags: self.flags,
            client: self.client.clone(),
            server: self.server.clone(),
            nonce: self.nonce,
            auth_time: self.time_bounds.auth_time(),
            start_time: self.time_bounds.start_time(),
            end_time: self.time_bounds.end_time(),
            renew_until: self.time_bounds.renew_until(),
        };

        let ticket_reply_params = crate::proto::reply::tgt::build_tgt(primary_key, ticket_params)?;

        let TicketReplyParams {
            ticket_enc_part,
            session_key,
            server,
            nonce,
            flags,
            auth_time,
            start_time,
            end_time,
            renew_until,
        } = ticket_reply_params;

        let ticket = EncTicket {
            tkt_vno: 5,
            service: server.clone(),
            enc_part: ticket_enc_part,
        };

        let kdc_session_key: KdcEncryptionKey = session_key.try_into()?;

        let (server_name, server_realm) = (&server).try_into()?;

        let auth_time = KerberosTime::from_system_time(auth_time)
            .map_err(|_| KrbError::DerEncodeKerberosTime)?;
        let start_time = Some(
            KerberosTime::from_system_time(start_time)
                .map_err(|_| KrbError::DerEncodeKerberosTime)?,
        );
        let end_time = KerberosTime::from_system_time(end_time)
            .map_err(|_| KrbError::DerEncodeKerberosTime)?;
        let renew_till = renew_until
            .map(KerberosTime::from_system_time)
            .transpose()
            .map_err(|_| KrbError::DerEncodeKerberosTime)?;

        let last_req: Vec<LastRequestItem> = vec![LastRequestItem::None(SystemTime::UNIX_EPOCH)];
        let last_req = last_req
            .iter()
            .map(|i| i.try_into())
            .collect::<Result<Vec<LastReqItem>, KrbError>>()?;

        let enc_kdc_rep_part = EncKdcRepPart {
            key: kdc_session_key,
            last_req,
            nonce,
            key_expiration: None,
            flags,
            auth_time,
            start_time,
            end_time,
            renew_till,
            server_realm,
            server_name,
            client_addresses: None,
            encrypted_pa_data: None,
        };

        trace!(?enc_kdc_rep_part);

        let (etype_info2, enc_part) = user_key.encrypt_as_rep_part(enc_kdc_rep_part)?;

        let name = self.client;

        let pa_data = Some(PreauthData {
            etype_info2: vec![etype_info2],
            ..Default::default()
        });

        Ok(KerberosReply::AS(AuthenticationReply {
            name,
            enc_part,
            pa_data,
            ticket,
        }))
    }
}
