require 'spec_helper'
require 'whois/record/parser/whois.sk-nic.sk.rb'

# Format with "Domain Status" and a "Domain registrant" block
describe Whois::Record::Parser::WhoisSkNicSk, "format 2024" do

  def parser(name)
    body = File.read(fixture("responses", "whois.sk-nic.sk/sk/#{name}.txt"))
    described_class.new(Whois::Record::Part.new(body: body))
  end

  subject { parser("format_2024_registered") }

  it "reads the domain" do
    expect(subject.status).to eq(:registered)
    expect(subject.registered?).to eq(true)
    expect(subject.created_on).to eq(Time.parse("2003-07-24"))
    expect(subject.nameservers.size).to eq(4)
  end

  it "reads the holder and the registrar" do
    holder = subject.registrant_contacts.first
    expect(holder.id).to eq("mmr-170347")
    expect(holder.organization).to eq("Google Ireland Holdings Unlimited Company")
    expect(subject.registrar.id).to eq("MARK-0292")
    expect(subject.registrar.organization).to eq("MarkMonitor International Limited")
  end

  it "keeps both blocks when holder and registrar share an id" do
    registry = parser("format_2024_registry")
    expect(registry.registrant_contacts.first.id).to eq("EURO-0001")
    expect(registry.registrant_contacts.first.name).to eq("SK-NIC, a.s.")
    expect(registry.registrar.name).to eq("SK-NIC, a.s.")
  end

  it "reads the technical contact block" do
    record = parser("format_2024_tech_contact")
    expect(record.status).to eq(:registered)
    expect(record.registrant_contacts.first.id).to eq("RASC-0001")
    expect(record.registrar.id).to eq("RING-0002")
    expect(record.technical_contacts.first.id).to eq("RASM-0001")
  end

  it "reads the administrative contact block" do
    record = parser("format_2024_admin_contact")
    expect(record.status).to eq(:registered)
    expect(record.admin_contacts.first.id).to eq("NMS509109")
    expect(record.registrant_contacts.first.id).to eq("NMS509108")
  end

  it "treats redemption period as expired" do
    body = File.read(fixture("responses", "whois.sk-nic.sk/sk/format_2024_registered.txt"))
    body = body.sub(/^Domain Status:.*$/, "Domain Status:                redemptionPeriod")
    expect(described_class.new(Whois::Record::Part.new(body: body)).status).to eq(:expired)
  end

end
