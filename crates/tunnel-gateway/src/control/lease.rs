//! 控制处理器提前取消时也要回收当前注册代次及其访问者租约。

use std::sync::Arc;
use tunnel_session::State;
use uuid::Uuid;

pub(super) struct RegisteredControl<'a> {
    state: &'a Arc<State>,
    device: &'a str,
    generation: Uuid,
    active: bool,
}

impl<'a> RegisteredControl<'a> {
    pub(super) fn new(state: &'a Arc<State>, device: &'a str, generation: Uuid) -> Self {
        Self {
            state,
            device,
            generation,
            active: true,
        }
    }

    pub(super) async fn close(mut self) {
        self.state.close_control(self.device, self.generation).await;
        self.active = false;
    }
}

impl Drop for RegisteredControl<'_> {
    fn drop(&mut self) {
        if self.active {
            let (state, device, generation) =
                (self.state.clone(), self.device.to_owned(), self.generation);
            // 清理时只移除仍匹配的代次，设备重连后的会话由自己的处理器维护。
            tokio::spawn(async move { state.close_control(&device, generation).await });
        }
    }
}
