import { createClient } from '@supabase/supabase-js';
import { createHash, randomBytes, randomUUID } from 'node:crypto';

const projectUrl = 'https://qgqsgrpwskrbtgyjupfh.supabase.co';
const publishable = 'sb_publishable_2DXLN7Mz-t_U0-esF9w8CQ_Q-YBdGXC';
const hashPassword = password => createHash('sha256').update(password).digest('hex');
const authOptions = {auth:{autoRefreshToken:false, persistSession:false, detectSessionInUrl:false}};

function validCpf(cpf) {
  if (!/^\d{11}$/.test(cpf) || /^(\d)\1{10}$/.test(cpf)) return false;
  for (const length of [9, 10]) {
    const sum = Array.from(cpf.slice(0, length), (digit, index) =>
      Number(digit) * (length + 1 - index)).reduce((total, value) => total + value, 0);
    if (Number(cpf[length]) !== (sum * 10) % 11 % 10) return false;
  }
  return true;
}

export default async function handler(req, res) {
  res.setHeader('Cache-Control', 'no-store');
  if (req.method !== 'POST') {
    res.setHeader('Allow', 'POST');
    return res.status(405).json({erro:'Método não permitido.'});
  }
  if (req.body?.acao === 'entrar') return signIn(req.body, res);
  if (req.body?.acao === 'redefinir' || req.body?.acao === 'trocar') return managePassword(req, res);
  if (!req.body || typeof req.body !== 'object' ||
      !['nome','cpf','rg','senha'].every(field => typeof req.body[field] === 'string')) {
    return res.status(400).json({erro:'Preencha todos os campos.'});
  }
  const nome = req.body.nome.trim();
  const cpf = req.body.cpf.replace(/[.\s-]/g, '');
  const rg = req.body.rg.trim();
  const senha = req.body.senha;
  if (nome.length < 3 || nome.length > 120 || !/\s/.test(nome) ||
      !validCpf(cpf) || !/^[A-Za-z0-9. /-]{3,25}$/.test(rg) ||
      new TextEncoder().encode(senha).length > 72 || senha.length < 10 ||
      senha.includes(cpf) || senha.replace(/\D/g, '') === rg.replace(/\D/g, '') && !/[a-z]/i.test(senha)) {
    return res.status(400).json({erro:'Confira o nome completo, CPF, RG e senha. Use uma senha de 10 a 72 caracteres diferente dos documentos.'});
  }
  const secret = process.env.SUPABASE_SECRET_KEY;
  if (!secret?.startsWith('sb_secret_')) {
    return res.status(503).json({erro:'Solicitação indisponível. Procure o administrador.'});
  }
  const supabase = createClient(projectUrl, secret, authOptions);
  const {data:existing,error:lookupError} = await supabase.from('guarda_solicitacoes')
    .select('usuario_id').eq('cpf', cpf).maybeSingle();
  if (lookupError) return res.status(503).json({erro:'Solicitação indisponível. Tente novamente.'});
  if (existing) return res.status(202).json({ok:true});
  const alias = 'acesso-' + randomUUID() + '@guarda-10bpm.vercel.app';
  const {data,error} = await supabase.auth.admin.createUser({
    email:alias, password:senha, email_confirm:true
  });
  if (error || !data?.user?.id) {
    return res.status(503).json({erro:'Não foi possível enviar a solicitação. Tente novamente.'});
  }
  const {error:saveError} = await supabase.from('guarda_solicitacoes').insert({
    usuario_id:data.user.id, nome, cpf, rg, login_alias:alias
  });
  if (saveError) {
    if (saveError.code?.startsWith('22') || saveError.code?.startsWith('23') || saveError.code === '42501') {
      await supabase.auth.admin.deleteUser(data.user.id);
    }
    if (saveError.code === '23505') return res.status(202).json({ok:true});
    return res.status(503).json({erro:'Não foi possível concluir a solicitação. Procure o administrador.'});
  }
  return res.status(202).json({ok:true});
}

async function signIn(body, res) {
  const cpf = typeof body.cpf === 'string' ? body.cpf : '';
  const senha = typeof body.senha === 'string' ? body.senha : '';
  if (!validCpf(cpf) || !senha || new TextEncoder().encode(senha).length > 72) {
    return res.status(400).json({erro:'Confira seu CPF e sua senha.'});
  }
  const secret = process.env.SUPABASE_SECRET_KEY;
  if (!secret?.startsWith('sb_secret_')) {
    return res.status(503).json({erro:'Login por CPF indisponível. Procure o administrador.'});
  }
  const server = createClient(projectUrl, secret, authOptions);
  const {data:request,error:lookupError} = await server.from('guarda_solicitacoes')
    .select('login_alias, aprovada_em').eq('cpf', cpf).maybeSingle();
  if (lookupError) return res.status(503).json({erro:'Login indisponível. Tente novamente.'});
  const client = createClient(projectUrl, publishable, authOptions);
  // Send invalid CPFs through the same authentication path as wrong passwords.
  const email = request?.login_alias || 'acesso-' + randomUUID() + '@guarda-10bpm.vercel.app';
  const {data,error} = await client.auth.signInWithPassword({email,password:senha});
  if (error || !request || !data?.session) {
    return res.status(401).json({erro:'Confira seu CPF e sua senha. Se fez uma solicitação recente, aguarde a aprovação.'});
  }
  if (!request.aprovada_em) {
    await client.auth.signOut({scope:'local'});
    return res.status(403).json({erro:'Conta aguardando aprovação da guarda.'});
  }
  const {data:profile,error:profileError} = await server.from('guarda_perfis')
    .select('excluido_em,redefinicao_em,senha_temporaria_hash').eq('usuario_id', data.session.user.id).maybeSingle();
  if (profileError || !profile || profile.excluido_em ||
      (profile.redefinicao_em && (Date.now() - Date.parse(profile.redefinicao_em) >= 86400000 ||
        hashPassword(senha) !== profile.senha_temporaria_hash))) {
    await client.auth.signOut({scope:'local'});
    return res.status(403).json({erro:'Acesso indisponível. Procure o administrador da guarda.'});
  }
  return res.status(200).json({
    access_token:data.session.access_token, refresh_token:data.session.refresh_token
  });
}

async function managePassword(req, res) {
  const authorization = req.headers.authorization;
  if (typeof authorization !== 'string' || !authorization.startsWith('Bearer ')) {
    return res.status(401).json({erro:'Entre novamente no sistema.'});
  }
  const secret = process.env.SUPABASE_SECRET_KEY;
  if (!secret?.startsWith('sb_secret_')) {
    return res.status(503).json({erro:'Operação indisponível.'});
  }
  const server = createClient(projectUrl, secret, authOptions);
  const client = createClient(projectUrl, publishable, {
    ...authOptions, global:{headers:{Authorization:authorization}}
  });
  const {data:identity,error:identityError} = await client.auth.getUser(authorization.slice(7));
  if (identityError || !identity?.user?.id) return res.status(401).json({erro:'Entre novamente no sistema.'});
  if (req.body.acao === 'redefinir') {
    const id = req.body.usuario_id;
    if (typeof id !== 'string' || !/^[0-9a-f-]{36}$/i.test(id)) {
      return res.status(400).json({erro:'Usuário inválido.'});
    }
    const temporary = randomBytes(15).toString('base64url') + 'a1!';
    const {data,error} = await client.rpc('guarda_preparar_redefinicao', {
      p_id:id, p_hash:hashPassword(temporary)
    });
    if (error || !data) return res.status(403).json({erro:'Esta conta não pode receber uma senha temporária.'});
    const update = await server.auth.admin.updateUserById(id,{password:temporary});
    if (update.error) return res.status(503).json({erro:'A redefinição falhou. Tente gerar outra senha temporária.'});
    return res.status(200).json({senha_temporaria:temporary});
  }

  const {temporaria, senha} = req.body;
  if (typeof temporaria !== 'string' || typeof senha !== 'string' ||
      senha.length < 10 || new TextEncoder().encode(senha).length > 72 || temporaria === senha) {
    return res.status(400).json({erro:'Informe a senha temporária e uma senha nova de no mínimo 10 caracteres.'});
  }
  const {data:pending,error:pendingError} = await client.rpc('guarda_minha_redefinicao');
  const id = identity.user.id;
  const oldHash = hashPassword(temporaria);
  const {data:state,error:stateError} = await server.from('guarda_perfis')
    .select('senha_temporaria_hash').eq('usuario_id',id).maybeSingle();
  if (pendingError || stateError || !pending || state?.senha_temporaria_hash !== oldHash) {
    return res.status(403).json({erro:'A senha temporária está incorreta ou expirou.'});
  }
  const reservation = await server.rpc('guarda_reservar_troca',{p_id:id,p_hash:oldHash});
  if (reservation.error || !reservation.data) {
    return res.status(409).json({erro:'Já existe uma troca em andamento. Aguarde e tente novamente.'});
  }
  const update = await server.auth.admin.updateUserById(id,{password:senha});
  if (update.error) return res.status(503).json({erro:'Não foi possível trocar a senha. Tente novamente.'});
  const done = await server.rpc('guarda_concluir_redefinicao',{p_id:id,p_hash:oldHash});
  if (done.error || !done.data) return res.status(503).json({erro:'Não foi possível concluir a troca. Procure o administrador.'});
  return res.status(200).json({ok:true});
}
