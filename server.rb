# Feito pelo Claude

require 'webrick'
require 'webrick/https'
require 'json'
require_relative 'cert'

class MinimalServer
  def initialize(port = 8443, cert_file = 'server_cert.pem', key_file = 'server_key.pem')
    @port = port
    @cert_file = cert_file
    @key_file = key_file
  end

  def start
    server = WEBrick::HTTPServer.new(
      Port: @port,
      SSLEnable: true,
      SSLCertificate: OpenSSL::X509::Certificate.new(File.read(@cert_file)),
      SSLPrivateKey: OpenSSL::PKey::RSA.new(File.read(@key_file))
    )

    server.mount_proc '/' do |req, res|
      handle_request(req, res)
    end

    trap('INT') { server.shutdown }
    server.start
  end

  private

  def handle_request(req, res)
    # Apenas HTTPS
    return error_response(res, 403, 'HTTPS Required') unless req.ssl?

    return welcome(res) if req.request_method == 'GET'

    # Apenas POST
    return error_response(res, 405, 'Method Not Allowed') unless req.request_method == 'POST'

    # Validar URL: apenas letras e /
    path = req.path
    return error_response(res, 400, 'Invalid path characters') unless valid_path?(path)

    # Apenas JSON
    return error_response(res, 400, 'Content-Type must be application/json') unless json_content_type?(req)

    # Parse JSON
    begin
      body = JSON.parse(req.body)
    rescue JSON::ParserError
      return error_response(res, 400, 'Invalid JSON')
    end

    # Extrai o Ãºltimo segmento da URL como nome do mÃ©todo
    method_name = extract_method_name(path)
    return error_response(res, 400, 'Invalid method name') if method_name.empty?

    # Chama o mÃ©todo
    call_method(res, method_name, body)
  end

  def valid_path?(path)
    path.match?(/\A[a-z\/]+\z/i)
  end

  def json_content_type?(req)
    content_type = req.header['content-type']&.first.to_s
    content_type.include?('application/json')
  end

  def extract_method_name(path)
    path.split('/').reject(&:empty?).last.to_s.downcase
  end

  def call_method(res, method_name, body)
    if respond_to?(method_name, true)
      result = send(method_name, body)
      res['Content-Type'] = 'application/json'
      res.body = result.to_json
    else
      error_response(res, 404, "Method '#{method_name}' not found")
    end
  end

  def error_response(res, status, message)
    res.status = status
    res['Content-Type'] = 'application/json'
    res.body = { error: message }.to_json
  end

  def welcome(res)
    res.body = File.read "index.html"
  end
end
