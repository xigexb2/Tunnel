//! 登录和工作流使用的 FRP 明文编解码

use bytes::BytesMut;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};

use crate::framing;
use crate::hello::{BINARY_UDP, CLIENT_HELLO, Negotiation, SERVER_HELLO};
use crate::{
    BootstrapInfo, ClientHello, ControlConnection, ControlRole, Error, Login, LoginResp, Message,
    MessageSelection, ServerHello, ServerSelection, WireProtocol,
};

/// 客户端在 v2 流开始时发送的协议标识
const V2_MAGIC: &[u8] = b"FRP\0\x02\r\n";

/// 加密启用前的 FRP 编解码器
#[derive(Debug)]
pub struct FrpCodec<S> {
    stream: S,
    protocol: WireProtocol,
    input: BytesMut,
    v2_first_message: bool,
    v2_magic_consumed: bool,
    binary_udp: bool,
    negotiation: Option<Negotiation>,
}

impl<S> FrpCodec<S> {
    /// 使用已知的 FRP 协议版本创建编解码器
    pub fn new(stream: S, protocol: WireProtocol) -> Self {
        Self {
            stream,
            protocol,
            input: BytesMut::new(),
            v2_first_message: true,
            v2_magic_consumed: false,
            binary_udp: false,
            negotiation: None,
        }
    }

    /// 获取明文消息协议版本
    pub fn protocol(&self) -> WireProtocol {
        self.protocol
    }

    /// 在首帧以后移交工作流，完整帧读操作不会预读其数据
    pub fn into_inner(self) -> S {
        self.stream
    }

    /// 借用底层流
    pub fn get_mut(&mut self) -> &mut S {
        &mut self.stream
    }

    /// 标记上游线路适配器已经读过 v2 协议标识
    pub fn mark_v2_magic_consumed(&mut self) {
        self.v2_magic_consumed = true;
    }

    /// 启用 v2 二进制 UDP Encapsulation 协商
    pub fn set_binary_udp_supported(&mut self, supported: bool) {
        self.binary_udp = supported;
    }

    /// 返回已选的 v2 UDP 编码，空值代表使用 JSON
    pub fn udp_packet_codec(&self) -> Option<&'static str> {
        self.negotiation
            .as_ref()
            .filter(|value| value.binary_udp)
            .map(|_| BINARY_UDP)
    }

    /// 判断流上是否成功交换过 v2 Hello
    pub fn has_client_hello(&self) -> bool {
        self.negotiation.is_some()
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> FrpCodec<S> {
    /// 自动识别协议并读取首条消息
    pub async fn accept(
        stream: S,
        expected: Option<WireProtocol>,
    ) -> Result<(Self, Message), Error> {
        Self::accept_with_binary_udp(stream, expected, false).await
    }

    /// 自动识别协议并按本端 UDP 能力协商、读取首条消息
    pub async fn accept_with_binary_udp(
        stream: S,
        expected: Option<WireProtocol>,
        binary_udp: bool,
    ) -> Result<(Self, Message), Error> {
        let mut codec = Self::new(stream, WireProtocol::V1);
        framing::fill(&mut codec.stream, &mut codec.input, 1).await?;
        if codec.input[0] == V2_MAGIC[0] {
            codec.protocol = WireProtocol::V2;
        }
        if let Some(expected) = expected
            && expected != codec.protocol
        {
            return Err(Error::ProtocolMismatch {
                expected,
                actual: codec.protocol,
            });
        }
        codec.set_binary_udp_supported(binary_udp);
        let message = codec.read_message().await?;
        Ok((codec, message))
    }

    /// 读取明文消息，服务端在 v2 首条消息前处理可选的 Hello
    ///
    /// 服务端必须在取消握手后关闭或丢弃连接
    pub async fn read_message(&mut self) -> Result<Message, Error> {
        if self.protocol == WireProtocol::V2 && self.v2_first_message {
            if !self.v2_magic_consumed {
                framing::fill(&mut self.stream, &mut self.input, V2_MAGIC.len()).await?;
                if &self.input[..] != V2_MAGIC {
                    return Err(Error::InvalidMagic);
                }
                self.input.clear();
                self.v2_magic_consumed = true;
            }
            let (frame_type, payload) =
                framing::read_v2_frame(&mut self.stream, &mut self.input).await?;
            self.v2_first_message = false;
            if frame_type == CLIENT_HELLO {
                self.answer_client_hello(&payload).await?;
                let message = self.read_message_after_handshake().await?;
                if !matches!(message, Message::Login(_)) {
                    return Err(Error::MessageTypeMismatch);
                }
                return Ok(message);
            }
            return framing::decode_v2_message(frame_type, &payload);
        }
        self.read_message_after_handshake().await
    }

    /// 发起明文登录，返回登录结果并保留 v2 密钥派生上下文
    pub async fn client_login(
        &mut self,
        bootstrap: BootstrapInfo,
        login: Login,
    ) -> Result<LoginResp, Error> {
        if self.protocol == WireProtocol::V2 {
            self.write_v2_magic().await?;
            let hello = ClientHello::generate(bootstrap, self.binary_udp)?;
            let client_payload = serde_json::to_vec(&hello)?;
            framing::write_v2_frame(&mut self.stream, CLIENT_HELLO, &client_payload).await?;
            self.write_message(&Message::Login(login)).await?;
            let (frame_type, server_payload) =
                framing::read_v2_frame(&mut self.stream, &mut self.input).await?;
            if frame_type != SERVER_HELLO {
                return Err(Error::MessageTypeMismatch);
            }
            let server_hello: ServerHello = serde_json::from_slice(&server_payload)?;
            let algorithm = hello.verify(&server_hello)?;
            self.negotiation = Some(Negotiation::new(
                algorithm,
                server_hello.selected.message.udp_packet_codec == BINARY_UDP,
                &client_payload,
                &server_payload,
            ));
            self.v2_first_message = false;
        } else {
            self.write_message(&Message::Login(login)).await?;
        }
        match self.read_message_after_handshake().await? {
            Message::LoginResp(response) => Ok(response),
            _ => Err(Error::MessageTypeMismatch),
        }
    }

    /// 回复 v2 ClientHello 并保存双方线上报文的摘要
    async fn answer_client_hello(&mut self, payload: &[u8]) -> Result<(), Error> {
        let client_hello: ClientHello = serde_json::from_slice(payload)?;
        let (server_hello, algorithm) = match client_hello.select(self.binary_udp) {
            Ok(selection) => selection,
            Err(Error::Hello(reason)) => {
                let response = ServerHello {
                    selected: ServerSelection {
                        message: MessageSelection {
                            codec: "json".into(),
                            ..MessageSelection::default()
                        },
                        ..ServerSelection::default()
                    },
                    error: reason.clone(),
                };
                let server_payload = serde_json::to_vec(&response)?;
                framing::write_v2_frame(&mut self.stream, SERVER_HELLO, &server_payload).await?;
                return Err(Error::Hello(reason));
            }
            Err(error) => return Err(error),
        };
        let server_payload = serde_json::to_vec(&server_hello)?;
        framing::write_v2_frame(&mut self.stream, SERVER_HELLO, &server_payload).await?;
        self.negotiation = Some(Negotiation::new(
            algorithm,
            server_hello.selected.message.udp_packet_codec == BINARY_UDP,
            payload,
            &server_payload,
        ));
        Ok(())
    }

    /// 明文 LoginResp 成功发送或读取后，切换为加密控制流
    pub fn into_control(
        self,
        key: &[u8],
        role: ControlRole,
    ) -> Result<ControlConnection<S>, Error> {
        ControlConnection::new(self.stream, self.protocol, self.negotiation, key, role)
    }
}

impl<S: AsyncRead + Unpin> FrpCodec<S> {
    /// 读取一个明文消息帧，不消费 v2 协议标识
    pub async fn read_message_after_handshake(&mut self) -> Result<Message, Error> {
        framing::read_message(&mut self.stream, &mut self.input, self.protocol).await
    }
}

impl<S: AsyncWrite + Unpin> FrpCodec<S> {
    /// 在 v2 客户流起始处发送一次协议标识
    pub async fn write_v2_magic(&mut self) -> Result<(), Error> {
        if self.protocol != WireProtocol::V2 {
            return Err(Error::MessageTypeMismatch);
        }
        self.stream.write_all(V2_MAGIC).await?;
        self.stream.flush().await?;
        Ok(())
    }

    /// 写入一个明文消息帧
    pub async fn write_message(&mut self, message: &Message) -> Result<(), Error> {
        framing::write_message(&mut self.stream, self.protocol, message).await
    }

    /// 写入一个明文消息帧，不发送 v2 协议标识
    pub async fn write_message_after_handshake(&mut self, message: &Message) -> Result<(), Error> {
        self.write_message(message).await
    }
}
