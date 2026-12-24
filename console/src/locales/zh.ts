export default {
  app: { title: '管理', intro: '请使用管理员账户登录，以管理账户、应用和角色。', proof: '每项更改均由经过证明的授权模型决定，并记入日志。', signIn: '登录', signOut: '退出登录', signedInAs: '账户 {id}，{scope}，级别 {level}', central: '运营方', org: '组织 {n}', language: '语言', loading: '正在加载', skip: '跳到内容' },
  tabs: { accounts: '账户', apps: '应用', roles: '角色', password: '我的密码' },
  accounts: { id: '账户', scope: '范围', level: '级别', login: '用户名', sessions: '活动会话', actions: '操作', noLogin: '尚无用户名', add: '添加账户', idLabel: '账户编号', scopeLabel: '范围', orgLabel: '组织编号', centralLabel: '运营方（不属于任何组织）', orgOption: '组织', levelLabel: '级别', levelHelp: '0 是权限最高的级别。', submitAdd: '添加', delete: '删除', confirmDelete: '确认删除', revoke: '在所有设备上退出', credentials: '设置用户名和密码', loginLabel: '用户名', emailLabel: '电子邮件（可选）', passwordLabel: '新密码', passwordHelp: '至少 12 个字符。该账户将在所有设备上退出。', save: '保存', cancel: '取消', empty: '没有可显示的账户。' },
  apps: { heading: '各组织已启用的应用', org: '组织', app: '应用', enable: '启用应用', orgLabel: '组织编号', appLabel: '应用编号', submit: '启用', disable: '停用', empty: '没有已启用的应用。' },
  roles: { heading: '账户在各应用中的角色', account: '账户', app: '应用', rank: '等级', grant: '分配角色', accountLabel: '账户编号', appLabel: '应用编号', rankLabel: '等级', submit: '分配', revoke: '撤销', empty: '没有已分配的角色。' },
  password: { heading: '修改我的密码', current: '当前密码', new: '新密码', confirm: '确认新密码', help: '至少 12 个字符。您将在所有设备上退出，并需要重新登录。', submit: '修改密码', mismatch: '两次输入的新密码不一致。', done: '密码已修改。请使用新密码重新登录。' },
  outcome: { ok: '已完成。', forbidden: '已拒绝：模型不允许您的账户执行此操作。', expired: '您的会话已结束。请重新登录。', conflict: '此用户名已被其他账户使用。', weak_password: '密码至少需要 12 个字符。', invalid: '请求被拒绝。请检查输入的值。', network: '无法连接服务器。' },
}
