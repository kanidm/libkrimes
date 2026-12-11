// use crate::asn1::enc_kdc_rep_part::EncKdcRepPart;
use crate::asn1::{
    OctetString,
    // last_req::LastReqItem,
    transited_encoding::TransitedEncoding,
};
// use crate::proto::reply::KerberosReply;
use crate::proto::{
    // AuthenticationTimeBound, DerivedKey, EncTicket,
    EncTicketPart,
    EncryptedData,
    KdcEncryptionKey,
    KdcEncryptionProvider,
    KdcPrimaryKey,
    KerberosTime,
    KrbError,
    // LastRequestItem,
    Name,
    // PreauthData,
    SessionKey,
    TicketFlags,
};
use std::time::SystemTime;

/*
struct TicketParams {

    pub session_key: SessionKey,
    pub flags: TicketFlags,
    pub client: Name,
    pub server: Name,
    pub nonce: i32,
    pub auth_time: SystemTime,
    pub start_time: SystemTime,
    pub end_time: SystemTime,
    pub renew_until: Option<SystemTime>,
}
*/

pub struct TicketReplyParams {
    pub ticket_enc_part: EncryptedData,
    pub session_key: SessionKey,
    // client: Name,
    pub server: Name,
    pub nonce: i32,
    pub flags: TicketFlags,
    pub auth_time: SystemTime,
    pub start_time: SystemTime,
    pub end_time: SystemTime,
    pub renew_until: Option<SystemTime>,
}

pub fn build_tgt(
    primary_key: &KdcPrimaryKey,
    session_key: SessionKey,
    flags: TicketFlags,
    client: Name,
    server: Name,
    nonce: i32,
    auth_time: SystemTime,
    start_time: SystemTime,
    end_time: SystemTime,
    renew_until: Option<SystemTime>,
) -> Result<TicketReplyParams, KrbError> {
    let kdc_session_key: KdcEncryptionKey = session_key.clone().try_into()?;

    let (cname, crealm) = (&client).try_into()?;

    let k_auth_time =
        KerberosTime::from_system_time(auth_time).map_err(|_| KrbError::DerEncodeKerberosTime)?;
    let k_start_time = Some(
        KerberosTime::from_system_time(start_time).map_err(|_| KrbError::DerEncodeKerberosTime)?,
    );
    let k_end_time =
        KerberosTime::from_system_time(end_time).map_err(|_| KrbError::DerEncodeKerberosTime)?;
    let k_renew_till = renew_until
        .map(KerberosTime::from_system_time)
        .transpose()
        .map_err(|_| KrbError::DerEncodeKerberosTime)?;

    let transited = TransitedEncoding {
        tr_type: 1,
        // Since no transit has occured, we record an empty str.
        contents: OctetString::new(*b"").map_err(|_| KrbError::DerEncodeOctetString)?,
    };

    let ticket_inner = EncTicketPart {
        flags,
        key: kdc_session_key,
        crealm,
        cname,
        transited,
        auth_time: k_auth_time,
        start_time: k_start_time,
        end_time: k_end_time,
        renew_till: k_renew_till,
        client_addresses: None,
        authorization_data: None,
    };

    let ticket_enc_part = primary_key.encrypt_tgt(ticket_inner)?;

    Ok(TicketReplyParams {
        ticket_enc_part,
        session_key,
        server,
        nonce,
        flags,
        auth_time,
        start_time,
        end_time,
        renew_until,
    })
}
