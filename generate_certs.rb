require_relative 'cert'

puts "🔐 Gerando certificados SSL/TLS para Chrome no Windows"
puts ""

# Gerar CA
puts "1️⃣  Gerando Autoridade Certificadora (CA)..."
cert = Cert.new

cert.generate_ca(
  'ca_cert.pem',
  'ca_key.pem',
  cn: 'CN=MyCA',
  validity: 365 * 24 * 3600,
  subject_key_identifier: true,
  authority_key_identifier: true
)
puts "   ✅ CA gerada: ca_cert.pem, ca_key.pem"
puts ""

# Gerar Certificado do Servidor
puts "2️⃣  Gerando certificado do servidor..."
cert.generate_server(
  'server_cert.pem',
  'server_key.pem',
  'ca_cert.pem',
  'ca_key.pem',
  cn: 'CN=localhost',
  validity: 365 * 24 * 3600,
  subject_key_identifier: true,
  authority_key_identifier: true,
  subject_alt_name: [
    'DNS:localhost',
    'DNS:127.0.0.1',
    'DNS:*.localhost',
    'IP:127.0.0.1',
    'IP:192.168.1.1'  # Adicionar seu IP local se necessário
  ]
)
puts "   ✅ Certificado gerado: server_cert.pem, server_key.pem"
puts ""

# Gerar PKCS#12 para Chrome/Windows
puts "3️⃣  Gerando certificado em formato PKCS#12 para importar no Chrome..."
system(%Q{openssl pkcs12 -export -out server_cert.p12 -inkey server_key.pem -in server_cert.pem -certfile ca_cert.pem -password pass:})
puts "   ✅ Certificado gerado: server_cert.p12"
puts ""

puts "📋 Resumo dos arquivos gerados:"
puts "   CA:"
puts "     • ca_cert.pem      - Certificado da CA (importar como 'Trusted Root CA')"
puts "     • ca_key.pem       - Chave privada da CA"
puts ""
puts "   Servidor:"
puts "     • server_cert.pem  - Certificado do servidor"
puts "     • server_key.pem   - Chave privada do servidor"
puts "     • server_cert.p12  - Certificado em PKCS#12 (para Chrome)"
puts ""

puts "🔗 Para usar no servidor, atualize:"
puts "   server = MyServer.new(8443, 'server_cert.pem', 'server_key.pem')"
puts ""

puts "🖥️  Para importar no Chrome (Windows):"
puts "   1. Abra Chrome → Configurações → Privacidade e segurança → Gerenciar certificados"
puts "   2. Vá até 'Autoridades de Certificação Raiz Confiáveis'"
puts "   3. Clique 'Importar' e selecione 'ca_cert.pem'"
puts "   4. Confirme importar como 'Autoridades de Certificação Raiz Confiáveis'"
puts ""

# Exibir informações do certificado
puts "📄 Informações do certificado do servidor:"
system('openssl x509 -in server_cert.pem -text -noout | grep -A 20 "Subject:"')
