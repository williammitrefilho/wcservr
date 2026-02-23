require 'openssl'

class Cert
  attr_reader :key, :cert

  def initialize
    @key = nil
    @cert = nil
  end

  def self.generate_server(cert_file, key_file, ca_cert_file, ca_key_file, **options)
    new.generate_server(cert_file, key_file, ca_cert_file, ca_key_file, **options)
  end
  
  def generate_ca(cert_file, key_file, **options)
    generate_ca_internal(cert_file, key_file, options)
  end

  def generate_server(cert_file, key_file, ca_cert_file, ca_key_file, **options)
    generate_server_internal(cert_file, key_file, ca_cert_file, ca_key_file, options)
  end

  def self.exists?(cert_file, key_file)
    File.exist?(cert_file) && File.exist?(key_file)
  end

  private

  def generate_ca_internal(cert_file, key_file, options)
    @key = OpenSSL::PKey::RSA.new(2048)
    @cert = OpenSSL::X509::Certificate.new

    @cert.version = 2
    @cert.serial = 1
    @cert.subject = OpenSSL::X509::Name.parse(options[:cn] || 'CN=MyCA')
    @cert.issuer = @cert.subject
    @cert.public_key = @key.public_key
    @cert.not_before = Time.now
    @cert.not_after = Time.now + (options[:validity] || 365 * 24 * 3600)

    # Adicionar extensĂľes
    extensions = OpenSSL::X509::ExtensionFactory.new
    extensions.subject_certificate = @cert
    extensions.issuer_certificate = @cert

    add_extensions(@cert, extensions, options, is_ca: true)

    # Auto-assinar
    @cert.sign(@key, OpenSSL::Digest::SHA256.new)

    File.write(key_file, @key)
    File.write(cert_file, @cert)
  end

  def generate_server_internal(cert_file, key_file, ca_cert_file, ca_key_file, options)
    # Carregar CA
    ca_cert = OpenSSL::X509::Certificate.new(File.read(ca_cert_file))
    ca_key = OpenSSL::PKey::RSA.new(File.read(ca_key_file))

    @key = OpenSSL::PKey::RSA.new(2048)
    @cert = OpenSSL::X509::Certificate.new

    @cert.version = 2
    @cert.serial = (Time.now.to_i % 2**63)
    @cert.subject = OpenSSL::X509::Name.parse(options[:cn] || 'CN=localhost')
    @cert.issuer = ca_cert.subject
    @cert.public_key = @key.public_key
    @cert.not_before = Time.now
    @cert.not_after = Time.now + (options[:validity] || 365 * 24 * 3600)

    # Adicionar extensĂľes
    extensions = OpenSSL::X509::ExtensionFactory.new
    extensions.subject_certificate = @cert
    extensions.issuer_certificate = ca_cert

    add_extensions(@cert, extensions, options, is_ca: false)

    # Assinar com CA
    @cert.sign(ca_key, OpenSSL::Digest::SHA256.new)

    File.write(key_file, @key)
    File.write(cert_file, @cert)
  end

  def add_extensions(cert, factory, options, is_ca:)
    # basicConstraints
    if is_ca
      cert.add_extension(
        factory.create_extension('basicConstraints', 'CA:TRUE', true)
      )
    else
      cert.add_extension(
        factory.create_extension('basicConstraints', 'CA:FALSE', false)
      )
    end

    # keyUsage
    if is_ca
      cert.add_extension(
        factory.create_extension('keyUsage', 'keyCertSign, cRLSign', true)
      )
    else
      cert.add_extension(
        factory.create_extension('keyUsage', 'digitalSignature, keyEncipherment', false)
      )
    end

    # extendedKeyUsage
    unless is_ca
      cert.add_extension(
        factory.create_extension('extendedKeyUsage', 'serverAuth', false)
      )
    end

    # subjectKeyIdentifier
    if options[:subject_key_identifier] != false
      cert.add_extension(
        factory.create_extension('subjectKeyIdentifier', 'hash', false)
      )
    end

    # authorityKeyIdentifier
    if options[:authority_key_identifier] != false
      cert.add_extension(
        factory.create_extension('authorityKeyIdentifier', 'keyid:always', false)
      )
    end

    # subjectAltName
    if options[:subject_alt_name]
      alt_names = options[:subject_alt_name].join(', ')
      cert.add_extension(
        factory.create_extension('subjectAltName', alt_names, false)
      )
    end
  end
end
