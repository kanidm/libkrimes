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
    etype: EncryptionType,
    // // etypes: Vec<EncryptionType>,

    auth_time: SystemTime,
    start_time: SystemTime,
    end_time: SystemTime,
    renew_till: Option<SystemTime>
}

struct TicketReplyParams {
    session_key: SessionKey,
    ticket: EncryptedData,
    client: Name,
    server: Name,
    nonce: i32,
    flags: TicketFlags,
}

impl KdcPrimaryKey {

    fn build_tgt(&self,
        params: TicketParams,
    ) -> Result<TicketReplyParams, KrbError> {


        // Session Key should be based on


        // Build and encrypt the reply.

        // What etype is supported? We don't care but the next stage does.

        let session_key = SessionKey::new();
        let session_key: KdcEncryptionKey = session_key.clone().try_into()?;

        let (cname, crealm) = (&params.client).try_into()?;
        // let (server_name, server_realm) = (&self.server).try_into()?;

        let auth_time = KerberosTime::from_system_time(params.auth_time)
            .map_err(|_| KrbError::DerEncodeKerberosTime)?;
        let start_time = Some(
            KerberosTime::from_system_time(params.start_time)
                .map_err(|_| KrbError::DerEncodeKerberosTime)?,
        );
        let end_time = KerberosTime::from_system_time(params.end_time)
            .map_err(|_| KrbError::DerEncodeKerberosTime)?;
        let renew_till =
        params
            .renew_until
            .map(KerberosTime::from_system_time)
            .transpose()
            .map_err(|_| KrbError::DerEncodeKerberosTime)?;

        let transited = TransitedEncoding {
            tr_type: 1,
            // Since no transit has occured, we record an empty str.
            contents: OctetString::new(*b"").map_err(|_| KrbError::DerEncodeOctetString)?,
        };

        let ticket_inner = EncTicketPart {
            flags: self.flags,
            key: session_key,
            crealm,
            cname,
            transited,
            auth_time,
            start_time,
            end_time,
            renew_till,
            client_addresses: None,
            authorization_data: None,
        };

        let ticket = primary_key.encrypt_tgt(self.server, ticket_inner)?;



        Ok(TicketReplyParams {
            session_key,
            ticket,
            // etype,

        })

    }





}
*/

pub fn build_tgt(
    primary_key: &KdcPrimaryKey,
    session_key: SessionKey,
    flags: TicketFlags,
    client: Name,
    auth_time: SystemTime,
    start_time: SystemTime,
    end_time: SystemTime,
    renew_until: Option<SystemTime>,
) -> Result<EncryptedData, KrbError> {
    // let session_key = SessionKey::new();
    let kdc_session_key: KdcEncryptionKey = session_key.try_into()?;

    let (cname, crealm) = (&client).try_into()?;

    let auth_time =
        KerberosTime::from_system_time(auth_time).map_err(|_| KrbError::DerEncodeKerberosTime)?;
    let start_time = Some(
        KerberosTime::from_system_time(start_time).map_err(|_| KrbError::DerEncodeKerberosTime)?,
    );
    let end_time =
        KerberosTime::from_system_time(end_time).map_err(|_| KrbError::DerEncodeKerberosTime)?;
    let renew_till = renew_until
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
        auth_time,
        start_time,
        end_time,
        renew_till,
        client_addresses: None,
        authorization_data: None,
    };

    primary_key.encrypt_tgt(ticket_inner)
}
