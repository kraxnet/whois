require 'spec_helper'
require 'whois/record/parser/whois.nic.cz.rb'

describe Whois::Record::Parser::WhoisNicCz, "VIP domain" do

  subject do
    file = fixture("responses", "whois.nic.cz/cz/status_vip.txt")
    described_class.new(Whois::Record::Part.new(body: File.read(file)))
  end

  it "is a registered domain" do
    expect(subject.status).to eq([:vip])
    expect(subject.registered?).to eq(true)
    expect(subject.expires_on).to eq(Time.parse("2027-02-21"))
    expect(subject.registrar.id).to eq("REG-CORE")
    expect(subject.registrant_contacts.first.id).to eq("C14397111-CZ")
  end

end
